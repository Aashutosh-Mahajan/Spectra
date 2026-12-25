"""Dependencies: what is installed, and which versions have published advisories.

Versions come from lockfiles (or exact pins). Advisories come from osv.dev,
which receives package names and versions and nothing else. ``--offline``
turns that off.
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from spectra_audit.core import cvss
from spectra_audit.core.config import user_dir
from spectra_audit.core.inventory import Inventory
from spectra_audit.core.models import SEVERITIES, Finding, sev_rank
from spectra_audit.core.text import Lines, between
from spectra_audit.engine.checks import make
from spectra_audit.engine.patterns import SEVERITY_SCORE

OSV = "https://api.osv.dev/v1"


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    file: str
    line: int = 1
    dev: bool = False


# -- parsers --------------------------------------------------------------

def _line_of(text: str, needle: str, start: int = 0) -> tuple[int, int]:
    """(line number, offset) of ``needle``; falls back to line 1."""
    at = text.find(needle, start)
    return (text.count("\n", 0, at) + 1, at) if at >= 0 else (1, start)


def _npm_lock(path: str, text: str) -> Iterator[Package]:
    data = json.loads(text)
    if isinstance(data.get("packages"), dict):
        places = Lines(text)
        lines = {m.group(1): places.at(m.start())
                 for m in re.finditer(r'^[ \t]*"((?:[^"\n]*/)?node_modules/[^"\n]+)"[ \t]*:[ \t]*\{', text, re.MULTILINE)}
        for key, info in data["packages"].items():
            if "node_modules/" not in key or info.get("link") or not info.get("version"):
                continue
            name = info.get("name") or key.rsplit("node_modules/", 1)[1]
            yield Package("npm", name, info["version"], path, lines.get(key, 1),
                          bool(info.get("dev") or info.get("devOptional")))
        return
    stack = [data.get("dependencies") or {}]
    while stack:
        for name, info in stack.pop().items():
            if isinstance(info, dict):
                if re.match(r"\d", str(info.get("version", ""))):
                    yield Package("npm", name, info["version"], path, _line_of(text, f'"{name}"')[0], bool(info.get("dev")))
                stack.append(info.get("dependencies") or {})


def _yarn_lock(path: str, text: str) -> Iterator[Package]:
    name, line = "", 0
    for number, row in enumerate(text.split("\n"), 1):
        if row and not row[0].isspace() and row.rstrip().endswith(":") and not row.startswith("#"):
            first = row.rstrip(":").split(",")[0].strip().strip('"')
            match = re.match(r"(@?[^@]+)@", first)
            name, line = (match.group(1), number) if match else ("", 0)
            if "@workspace:" in first or "@link:" in first:
                name = ""
        elif name and (match := re.match(r'\s+"?version"?:?\s+"?([^"\s]+)"?', row)):
            yield Package("npm", name, match.group(1), path, line)
            name = ""


def _pnpm_lock(path: str, text: str) -> Iterator[Package]:
    seen = set()
    inside = False
    for number, row in enumerate(text.split("\n"), 1):
        if re.match(r"^\S", row):
            inside = row.startswith("packages:")
        match = inside and re.match(r"^  '?/?((?:@[^/@\s]+/)?[^/@\s]+)[@/](\d[^:()'\s_]*)", row)
        if match and match.groups() not in seen:
            seen.add(match.groups())
            yield Package("npm", match.group(1), match.group(2), path, number)


def _bun_lock(path: str, text: str) -> Iterator[Package]:
    for number, row in enumerate(text.split("\n"), 1):
        if match := re.match(r'^\s*"[^"]+":\s*\["((?:@[^/@"]+/)?[^/@"]+)@(\d[^"]*)"', row):
            yield Package("npm", match.group(1), match.group(2), path, number)


def _toml_lock(ecosystem: str) -> Callable[[str, str], Iterator[Package]]:
    def parse(path: str, text: str) -> Iterator[Package]:
        at = 0
        for item in tomllib.loads(text).get("package", []):
            name, version = item.get("name"), item.get("version")
            line, at = _line_of(text, f'name = "{name}"', at)
            source = item.get("source")
            local = isinstance(source, dict) and any(k in source for k in ("editable", "virtual", "directory", "path"))
            if not name or not version or local or (ecosystem == "crates.io" and not source):
                continue
            yield Package(ecosystem, name, version, path, line, item.get("category") == "dev")
    return parse


def _pipfile_lock(path: str, text: str) -> Iterator[Package]:
    data = json.loads(text)
    for section, dev in (("default", False), ("develop", True)):
        for name, info in (data.get(section) or {}).items():
            version = str(info.get("version", "")).lstrip("=")
            if version:
                yield Package("PyPI", name, version, path, _line_of(text, f'"{name}"')[0], dev)


def _requirements(path: str, text: str) -> Iterator[Package]:
    dev = re.search(r"(?i)(?:^|[-_./])(?:dev|devel|develop|development|tests?|testing|lint|linting|docs?|ci)(?=[-_./]|$)",
                    path.rsplit("/", 1)[-1]) is not None
    for number, row in enumerate(text.split("\n"), 1):
        match = re.match(r"^\s*([A-Za-z0-9][\w.\-]*)\s*(?:\[[^\]]*\]\s*)?===?\s*([\w.!+\-]+)", row)
        if match:
            yield Package("PyPI", match.group(1), match.group(2), path, number, dev)


def _go_mod(path: str, text: str) -> Iterator[Package]:
    block = ""
    for number, row in enumerate(text.split("\n"), 1):
        if opened := re.match(r"\s*(\w+)\s*\(\s*(?://.*)?$", row[:200]):
            block = opened.group(1)
        elif row.strip().startswith(")"):
            block = ""
        if block not in ("", "require"):
            continue
        match = len(row) < 1_000 and re.match(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+/\S+|[\w\-]+\.[\w.\-]+)\s+v(\d\S*)", row)
        if match and not row.lstrip().startswith(("module", "replace", "exclude", "retract")):
            yield Package("Go", match.group(1), match.group(2).replace("+incompatible", ""), path, number)


def _gemfile_lock(path: str, text: str) -> Iterator[Package]:
    inside = False
    for number, row in enumerate(text.split("\n"), 1):
        if re.match(r"^\S", row):
            inside = row.strip() == "GEM"
        elif inside and (match := re.match(r"^    ([\w.\-]+) \(([^)]+)\)$", row)):
            yield Package("RubyGems", match.group(1), match.group(2).split("-")[0], path, number)


def _composer_lock(path: str, text: str) -> Iterator[Package]:
    data = json.loads(text)
    for section, dev in (("packages", False), ("packages-dev", True)):
        for item in data.get(section) or []:
            version = str(item.get("version", "")).lstrip("v")
            if re.match(r"\d", version):
                yield Package("Packagist", item["name"], version, path, _line_of(text, f'"name": "{item["name"]}"')[0], dev)


def _pom(path: str, text: str) -> Iterator[Package]:
    properties = dict(re.findall(r"<([\w.\-]+)>([^<>\s]+)</\1>", text))
    places = Lines(text)
    for start, first, last, _ in between(text, "<dependency>", "</dependency>"):
        body = dict(re.findall(r"<(groupId|artifactId|version|scope)>\s*([^<\s]+)\s*</", text[first:last]))
        version = re.sub(r"\$\{([^${}]+)\}", lambda m: properties.get(m.group(1), ""), body.get("version", ""))
        if re.match(r"\d", version) and "artifactId" in body:
            yield Package("Maven", f"{body.get('groupId', '')}:{body['artifactId']}", version, path,
                          places.at(start), body.get("scope") == "test")


def _csproj(path: str, text: str) -> Iterator[Package]:
    for match in re.finditer(
            r'<Package(?:Reference|Version)\s+(?:Include|Update)="([^"<]+)"[^<>]*?\bVersion="(\d[^"<]*)"', text):
        yield Package("NuGet", match.group(1), match.group(2), path, text.count("\n", 0, match.start()) + 1)


def _workflow(path: str, text: str) -> Iterator[Package]:
    for match in re.finditer(r"uses:\s*[\"']?([\w.\-]+/[\w.\-]+)(?:/[\w./\-]+)?@v?(\d+\.\d+(?:\.\d+)?)\b", text):
        yield Package("GitHub Actions", match.group(1), match.group(2), path, text.count("\n", 0, match.start()) + 1)


_PARSERS: list[tuple[re.Pattern[str], Callable[[str, str], Iterator[Package]]]] = [
    (re.compile(r"(^|/)(package-lock|npm-shrinkwrap)\.json$"), _npm_lock),
    (re.compile(r"(^|/)yarn\.lock$"), _yarn_lock),
    (re.compile(r"(^|/)pnpm-lock\.yaml$"), _pnpm_lock),
    (re.compile(r"(^|/)bun\.lock$"), _bun_lock),
    (re.compile(r"(^|/)(poetry|uv|pdm)\.lock$"), _toml_lock("PyPI")),
    (re.compile(r"(^|/)Cargo\.lock$"), _toml_lock("crates.io")),
    (re.compile(r"(^|/)Pipfile\.lock$"), _pipfile_lock),
    (re.compile(r"(^|/)(requirements|constraints)[^/]*\.txt$|(^|/)requirements/[^/]+\.txt$"), _requirements),
    (re.compile(r"(^|/)go\.mod$"), _go_mod),
    (re.compile(r"(^|/)Gemfile\.lock$"), _gemfile_lock),
    (re.compile(r"(^|/)composer\.lock$"), _composer_lock),
    (re.compile(r"(^|/)pom\.xml$"), _pom),
    (re.compile(r"\.(cs|fs|vb)proj$|(^|/)Directory\.Packages\.props$"), _csproj),
    (re.compile(r"^\.github/workflows/[^/]+\.ya?ml$"), _workflow),
]


def packages(inventory: Inventory) -> tuple[list[Package], list[str]]:
    """Every pinned package, plus notes about files that could not be read."""
    found: dict[tuple[str, str, str], Package] = {}
    notes = []
    for path, info in inventory.files.items():
        if info.kind == "test":
            continue
        for pattern, parse in _PARSERS:
            if not pattern.search(path):
                continue
            try:
                for package in parse(path, inventory.text(path)):
                    key = (package.ecosystem, package.name.lower(), package.version)
                    if key not in found or (found[key].dev and not package.dev):
                        found[key] = package
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
                notes.append(f"{path} could not be read as a lockfile ({type(exc).__name__}).")
            break
    return list(found.values()), notes


# -- advisories -----------------------------------------------------------

@dataclass
class Advisory:
    id: str
    summary: str = ""
    severity: str = "medium"
    score: float = 0.0
    vector: str = ""
    aliases: list[str] = field(default_factory=list)
    fixed: dict[str, list[str]] = field(default_factory=dict)  # "ecosystem/name" -> fixed versions
    withdrawn: bool = False


class Unreachable(RuntimeError):
    """osv.dev did not answer."""


def _call(url: str, body: dict | None = None, timeout: float = 20) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json", "User-Agent": "spectra-audit"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:  # noqa: S310 - fixed https host
            return json.loads(reply.read())
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        raise Unreachable(str(getattr(exc, "reason", exc))) from None


def _advisory(raw: dict) -> Advisory:
    item = Advisory(
        id=raw["id"], summary=" ".join((raw.get("summary") or raw.get("details") or "").split())[:240],
        aliases=raw.get("aliases") or [], withdrawn=bool(raw.get("withdrawn")),
    )
    for entry in raw.get("severity") or []:
        if entry.get("type") == "CVSS_V3":
            try:
                item.vector = cvss.normalize(entry["score"])
                item.score = cvss.base_score(entry["score"])
                item.severity = cvss.severity_for(item.score)
            except cvss.VectorError:
                pass
    if not item.vector:
        label = str((raw.get("database_specific") or {}).get("severity", "")).lower()
        item.severity = {"moderate": "medium"}.get(label, label if label in SEVERITIES else "medium")
        item.score = SEVERITY_SCORE[item.severity]
    if item.id.startswith("MAL-"):
        item.severity, item.score = "critical", 9.8
    for affected in raw.get("affected") or []:
        package = affected.get("package") or {}
        key = f"{package.get('ecosystem')}/{str(package.get('name')).lower()}"
        for span in affected.get("ranges") or []:
            for event in span.get("events") or []:
                if "fixed" in event and span.get("type") != "GIT":
                    item.fixed.setdefault(key, []).append(event["fixed"])
    return item


def lookup(found: list[Package], cache: Path | None = None) -> dict[Package, list[Advisory]]:
    """Ask osv.dev about every package. Raises :class:`Unreachable`."""
    cache = cache or user_dir() / "cache" / "osv"
    ids: dict[Package, list[tuple[str, str]]] = {}
    batches = [found[i:i + 500] for i in range(0, len(found), 500)]

    def ask(batch: list[Package]) -> list[dict]:
        queries = [{"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version} for p in batch]
        return _call(f"{OSV}/querybatch", {"queries": queries}, 45).get("results") or []

    with ThreadPoolExecutor(max_workers=4) as pool:
        for batch, results in zip(batches, pool.map(ask, batches), strict=True):
            for package, result in zip(batch, results, strict=False):
                hits = [(v["id"], v.get("modified", "")) for v in (result or {}).get("vulns") or []]
                if hits:
                    ids[package] = hits

    wanted = sorted({hit for hits in ids.values() for hit in hits})

    def detail(hit: tuple[str, str]) -> Advisory:
        name, modified = hit
        file = cache / (re.sub(r"[^\w.-]", "_", f"{name}@{modified}") + ".json")
        try:
            return _advisory(json.loads(file.read_text("utf-8")))
        except (OSError, ValueError):
            pass
        try:
            raw = _call(f"{OSV}/vulns/{name}")
        except Unreachable:
            return Advisory(id=name)  # known to be vulnerable; details are missing
        try:
            cache.mkdir(parents=True, exist_ok=True)
            file.write_text(json.dumps(raw), "utf-8")
        except OSError:
            pass
        return _advisory(raw)

    with ThreadPoolExecutor(max_workers=12) as pool:
        details = dict(zip(wanted, pool.map(detail, wanted), strict=True))
    out = {}
    for package, hits in ids.items():
        advisories = [details[h] for h in hits if not details[h].withdrawn]
        if advisories:
            out[package] = _merge_aliases(advisories)
    return out


def _merge_aliases(items: list[Advisory]) -> list[Advisory]:
    """GHSA, CVE and PYSEC entries for one bug count once."""
    kept: list[Advisory] = []
    for item in sorted(items, key=lambda a: (not a.vector, not a.id.startswith("GHSA"), a.id)):
        names = {item.id, *item.aliases}
        if any(names & {k.id, *k.aliases} for k in kept):
            continue
        kept.append(item)
    return kept


def version_key(version: str) -> tuple:
    parts = re.split(r"[.\-+_]", version.lstrip("v"))
    return tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in parts)


def _upgrade(package: Package, advisories: Iterable[Advisory]) -> str:
    """The lowest version that fixes everything, or "" when one has no fix."""
    key = f"{package.ecosystem}/{package.name.lower()}"
    current = version_key(package.version)
    needed = []
    for item in advisories:
        later = sorted((v for v in item.fixed.get(key, []) if version_key(v) > current), key=version_key)
        if not later:
            return ""
        needed.append(later[0])
    return max(needed, key=version_key) if needed else ""


def to_findings(report: dict[Package, list[Advisory]]) -> list[Finding]:
    findings = []
    for package, advisories in report.items():
        worst = max(advisories, key=lambda a: (sev_rank(a.severity), a.score))
        malware = any(a.id.startswith("MAL-") for a in advisories)
        fixed = _upgrade(package, advisories)
        names = [next((x for x in [a.id, *a.aliases] if x.startswith("CVE-")), a.id) for a in advisories]
        count = len(advisories)
        problem = "is known malware" if malware else \
            f"has {'a known vulnerability' if count == 1 else f'{count} known vulnerabilities'}"
        lines = [f"{name}: {a.summary or 'no summary published'}" for name, a in zip(names, advisories, strict=True)]
        fix = None if malware else (
            f"Upgrade {package.name} to {fixed} or later." if fixed else
            f"No released version of {package.name} fixes everything. Check the advisories, or replace the package."
        )
        changes = {"fix": fix} if fix else {}
        findings.append(make(
            "malicious-dependency" if malware else "vulnerable-dependency", package.file, package.line,
            f"{package.name} {package.version}", title=f"{package.name} {package.version} {problem}",
            severity=worst.severity, score=worst.score or SEVERITY_SCORE[worst.severity], cvss=worst.vector,
            confidence="low" if package.dev and not malware else "high",
            description="\n".join(lines[:12]) + (f"\nand {count - 12} more" if count > 12 else "")
            + ("\nThis is a development dependency; it does not ship." if package.dev else ""),
            references=[f"https://osv.dev/vulnerability/{a.id}" for a in advisories[:12]],
            package={"ecosystem": package.ecosystem, "name": package.name, "version": package.version, "fixed": fixed,
                     "advisories": names, "dev": package.dev},
            **changes,
        ))
    return findings
