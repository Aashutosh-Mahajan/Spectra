"""The deterministic half of an audit: everything that needs no model.

One pass reads every file once: secrets, hidden text, pattern rules, structural
checks and the syntax tree the taint tracker works on. Large repositories are
split into chunks that run in separate processes.
"""

from __future__ import annotations

import fnmatch
import os
import re
import time
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import pairwise
from pathlib import Path

from spectra_audit.core import memory, suppress
from spectra_audit.core.config import Config
from spectra_audit.core.inventory import Inventory, read_text
from spectra_audit.core.models import SEVERITIES, FileInfo, Finding, fingerprint, sev_rank
from spectra_audit.core.text import between, plural
from spectra_audit.engine import checks, deps, flow, patterns, probe, secrets
from spectra_audit.engine.syntax import (
    MAX_PARSE_BYTES,
    Function,
    Syntax,
    family,
    outline_by_text,
    strip_comments,
    supported,
)

CHUNK_BYTES = 6_000_000
Progress = Callable[[str, int, int], None]


@dataclass(slots=True)
class Symbol:
    """Where a function is defined. The agents' ``trace`` tool looks these up."""

    name: str
    owner: str
    file: str
    start: int
    end: int

    @property
    def label(self) -> str:
        return f"{self.owner}.{self.name}" if self.owner else self.name


@dataclass(slots=True)
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    symbols: list[Symbol] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    packages: int = 0
    seconds: float = 0.0
    unlisted: list[Finding] = field(default_factory=list)  # in files with more findings than anybody reads


# -- code inside other files ----------------------------------------------

_SCRIPT = re.compile(r"<script\b", re.IGNORECASE)
_SCRIPT_END = re.compile(r"</script\s*>", re.IGNORECASE)
_BLANK = re.compile(r"[^\n]")


def embedded(lang: str, text: str) -> tuple[str, str] | None:
    """The script inside a page, component or notebook, with every line where it was."""
    if lang in ("vue", "svelte", "html", "astro"):
        kept, at, dialect = [], 0, "javascript"
        spans = []
        for _, start, end, _ in between(text, _SCRIPT, _SCRIPT_END):
            tag = text.find(">", start, end)
            if tag >= 0:
                spans.append((tag + 1, end, text[start:tag]))
        if lang == "astro" and (front := re.match(r"\s*---\n(.*?)\n---", text, re.DOTALL)):
            spans.insert(0, (front.start(1), front.end(1), 'lang="ts"'))
        for start, end, attributes in spans:
            if re.search(r"\bsrc\s*=|type\s*=\s*[\"'](?!module|text/(?:java|type)script|application/javascript)", attributes):
                continue
            if re.search(r"lang\s*=\s*[\"']tsx?[\"']", attributes):
                dialect = "typescript"
            kept += [_BLANK.sub(" ", text[at:start]), text[start:end]]
            at = end
        return (dialect, "".join(kept) + _BLANK.sub(" ", text[at:])) if kept else None
    if lang == "notebook":
        rows, is_code, inside = [], False, False
        for row in text.split("\n"):
            if match := re.search(r'"cell_type"\s*:\s*"(\w+)"', row):
                is_code = match.group(1) == "code"
            if re.search(r'"source"\s*:\s*\[\s*$', row):
                inside, row = is_code, ""
            elif inside and re.match(r"\s*\]", row):
                inside = False
            source = re.match(r'\s*"((?:[^"\\]|\\.)*)"\s*(?:,\s*)?$', row) if inside else None
            line = source.group(1) if source else ""
            line = re.sub(r"\\(n|t|\"|\\)", lambda m: {"n": "", "t": "\t"}.get(m.group(1), m.group(1)), line)
            rows.append("" if re.match(r"\s*[%!]", line) else line)
        return "python", "\n".join(rows)
    return None


# -- one file, one chunk --------------------------------------------------

_SAME_WEAKNESS = {"CWE-95": "CWE-94", "CWE-96": "CWE-94", "CWE-77": "CWE-78", "CWE-522": "CWE-798"}


def _enclosing(functions: list[Function], line: int) -> str:
    best = None
    for fn in functions:
        if fn.name and fn.start <= line <= fn.end and (best is None or fn.start >= best.start):
            best = fn
    return best.label if best else ""


FILE_SECONDS = 20       # what the pattern rules may take for one file
NEAR = 60               # lines between two steps of a path that still belong to it
MOST_IN_A_FILE = 500    # findings kept per file, the most serious first
NO_HELPER = "The process that parses files first could not be started, so larger files were searched with pattern rules only."


@dataclass
class _File:
    """What the scan of one file found."""

    hits: list[Finding] = field(default_factory=list)
    functions: list[Function] = field(default_factory=list)
    trees: list[tuple[Syntax, list[Function]]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _scan_file(path: str, lang: str, kind: str, text: str) -> _File:
    out = _File()
    until = time.monotonic() + FILE_SECONDS
    out.hits += secrets.scan(path, text, kind)
    is_test = kind == "test"
    if kind not in ("data", "lockfile"):
        out.hits += checks.hidden_text(path, text, kind)
    if kind == "lockfile":
        return out
    parts = [(lang, text)]
    if inner := embedded(lang, text):
        parts.append(inner)
    for dialect, body in parts:
        functions: list[Function] = []
        fits = len(body) <= MAX_PARSE_BYTES
        if supported(dialect) and fits and probe.helper.parses(dialect, body.encode("utf-8", "replace")):
            tree = Syntax(path, dialect, body)
            code, functions = tree.code_and_functions()
            if not is_test:
                out.trees.append((tree, functions))
                if dialect == "python":
                    out.hits += checks.blocking_in_async(tree)
            else:
                for fn in functions:
                    fn.node = None
        else:
            if supported(dialect):
                out.notes.append(f"{path} {'takes too long' if fits else 'is too large'} to parse; only pattern rules ran on it."
                                 if probe.helper.works else NO_HELPER)
            code = strip_comments(dialect, body)
            if kind == "source" and dialect not in ("html", "vue", "svelte", "sql"):
                functions = outline_by_text(path, dialect, code)
        out.functions += functions
        out.hits += patterns.scan_text(path, dialect, body, code, is_test, until)
        if check := checks.BY_LANG.get(dialect):
            out.hits += check(path, code)
    if re.match(r"\.github/(?:workflows|actions)/|(?:.*/)?action\.ya?ml$", path) and lang == "yaml":
        out.hits += checks.github_workflow(path, text)
    if time.monotonic() > until:
        out.notes.append(f"{path} took too long, so only part of the pattern rules ran on it.")
    return out


def _scan_chunk(root: str, files: list[tuple[str, str, str]]) -> tuple[list[Finding], list[Symbol], list[str]]:
    base = Path(root)
    found: dict[str, list[Finding]] = {}
    outline: dict[str, list[Function]] = {}
    tracker = flow.Tracker([])
    texts: dict[str, str] = {}
    notes: list[str] = []
    for path, lang, kind in files:
        try:
            text = read_text(base / path)
        except OSError:
            notes.append(f"{path} disappeared during the scan.")
            continue
        try:
            result = _scan_file(path, lang, kind, text)
        except Exception as exc:  # one odd file must not cost the scan of all others
            notes.append(f"{path} could not be scanned ({type(exc).__name__}).")
            continue
        notes += result.notes
        for tree, functions in result.trees:
            tracker.index(tree, functions)
            del tree
        result.trees.clear()
        outline[path] = result.functions
        if result.hits:
            found[path] = result.hits
            masked = secrets.redact(text)
            texts[path] = masked
            if masked != text:
                raw = text.split("\n")
                redacted = masked.split("\n")
                for hit in result.hits:
                    if not hit.code or hit.rule.startswith("secret-"):
                        continue
                    start = hit.line - 1
                    end = start + hit.code.count("\n") + 1
                    if raw[start:end] != redacted[start:end]:
                        hit.code = "\n".join(redacted[start:end])
                del raw, redacted

    @lru_cache(maxsize=1)
    def evidence(path: str) -> list[str]:
        text = texts[path] if path in texts else secrets.redact(read_text(base / path))
        return text.split("\n")

    def line_text(path: str, line: int) -> str:
        rows = evidence(path)
        return rows[line - 1] if 0 < line <= len(rows) else ""

    for finding in flow.to_findings(tracker.run(), line_text):
        found.setdefault(finding.file, []).append(finding)
    notes += [f"The data flow in {path} could not be followed completely." for path in sorted(tracker.unfinished)]

    findings: list[Finding] = []
    for path, hits in found.items():
        findings.extend(_settle(path, hits, outline.get(path, [])))
    symbols = [Symbol(fn.name, fn.owner, path, fn.start, fn.end)
               for path, functions in outline.items() for fn in functions if fn.name]
    return findings, symbols, list(dict.fromkeys(notes))


def _settle(path: str, hits: list[Finding], functions: list[Function]) -> list[Finding]:
    """One finding per defect in a file, each with its function and a stable identity."""
    hits.sort(key=lambda f: (not f.rule.startswith("flow-"), -sev_rank(f.severity), f.line))
    kept: list[Finding] = []
    taken: dict[tuple[int, str], Finding] = {}
    seen: Counter = Counter()
    for hit in hits:
        weakness = _SAME_WEAKNESS.get(hit.cwe, hit.cwe)
        if any((line, weakness) in taken for line in range(hit.line, max(hit.end_line, hit.line) + 1)):
            continue
        taken[(hit.line, weakness)] = hit
        kept.append(hit)
    for hit in sorted(kept, key=lambda f: f.line):
        hit.symbol = hit.symbol or _enclosing(functions, hit.line)
        if hit.rule == "hidden-tag-characters":  # decoded text that was invisible in the original
            hit.code = secrets.redact(hit.code)
        if hit.rule in patterns.by_id() and sev_rank(hit.severity) <= sev_rank("low"):
            hit.fingerprint = fingerprint(path, hit.rule, "")  # one per file; the rest become duplicates
            continue
        basis = (hit.rule, hit.symbol, re.sub(r"\s+", "", hit.code)[:400])
        hit.fingerprint = fingerprint(path, hit.rule, hit.code, hit.symbol, seen[basis])
        seen[basis] += 1
    return kept


def _chunks(files: list[FileInfo]) -> list[list[tuple[str, str, str]]]:
    """Files grouped by language family, so data flow inside one language stays together."""
    ordered = sorted(files, key=lambda f: (family(f.lang) if supported(f.lang) else "~", f.path))
    chunks: list[list[tuple[str, str, str]]] = [[]]
    size, group = 0, ""
    for info in ordered:
        name = family(info.lang) if supported(info.lang) else "~"
        if chunks[-1] and (size + info.size > CHUNK_BYTES or (name != group and size > CHUNK_BYTES // 2)):
            chunks.append([])
            size = 0
        chunks[-1].append((info.path, info.lang, info.kind))
        size, group = size + info.size, name
    return [c for c in chunks if c]


# -- the whole scan -------------------------------------------------------

def touches(finding: Finding, changed: dict[str, list[tuple[int, int]]], around: Iterable[tuple[int, int]] = (),
            slack: int = 3) -> bool:
    """Whether the finding, a step of its trace or the code between two steps sits on or next to a changed line.

    ``around`` names the functions it is in. An agent that misses a check points at the function, not at the change.
    """
    spots = [(finding.file, finding.line, finding.end_line or finding.line)]
    spots += [(finding.file, start, end) for start, end in around]
    spots += [(s.file, s.line, s.line) for s in finding.trace]
    spots += [(a.file, a.line, b.line) for a, b in pairwise(finding.trace) if a.file == b.file and 0 < b.line - a.line <= NEAR]
    return any(
        start <= last + slack and end >= first - slack
        for file, first, last in spots for start, end in changed.get(file, ())
    )


def _dependencies(inventory: Inventory, offline: bool) -> tuple[list[Finding], int, list[str]]:
    found, notes = deps.packages(inventory)
    if not found:
        return [], 0, notes
    if offline:
        notes.append("Offline: known vulnerabilities were not looked up for "
                     f"{plural(len(found), 'dependency', 'dependencies')}.")
        return [], len(found), notes
    try:
        findings = deps.to_findings(deps.lookup(found))
    except deps.Unreachable as exc:
        notes.append(f"osv.dev could not be reached ({exc}), so {len(found)} dependencies were not checked.")
        return [], len(found), notes
    for finding in findings:
        finding.fingerprint = fingerprint(finding.file, finding.rule, finding.code)
    return findings, len(found), notes


def run(
    inventory: Inventory, config: Config, changed: dict[str, list[tuple[int, int]]] | None = None,
    progress: Progress | None = None, history: bool = False,
) -> ScanResult:
    """Scan the inventory. With ``changed``, only findings that touch those lines are kept."""
    started = time.monotonic()
    tell = progress or (lambda *_: None)
    result = ScanResult()
    files = list(inventory.files.values())
    generated = {f.path for f in files if f.kind == "generated"}
    chunks = _chunks(files)
    total = len(files)
    tell("code", 0, total)

    with ThreadPoolExecutor(max_workers=1) as side:
        dependency_job = side.submit(_dependencies, inventory, config.offline)
        done = 0
        ordered = {}
        for index, (findings, symbols, notes) in _run_chunks(str(inventory.root), chunks, sum(f.size for f in files)):
            result.findings += findings
            ordered[index] = symbols, notes
            done += len(chunks[index])
            tell("code", done, total)
        for index in range(len(chunks)):
            symbols, notes = ordered.pop(index)
            result.symbols += symbols
            result.notes += [note for note in notes if note not in result.notes]
        tell("dependencies", 0, 1)
        findings, result.packages, notes = dependency_job.result()
        result.findings += findings
        result.notes += notes
        tell("dependencies", 1, 1)

    listed = set(inventory.files)
    for finding in [*checks.tracked_secrets(inventory), *checks.missing_lockfile(inventory, listed)]:
        finding.fingerprint = fingerprint(finding.file, finding.rule, "")
        result.findings.append(finding)
    if history and inventory.is_git:
        tell("history", 0, 1)
        # Masked values cannot be compared, so known secrets are matched by reading the files again.
        known = {h.value for f in result.findings if f.rule.startswith("secret-")
                 for h in secrets.find(inventory.text(f.file))}
        old, trouble = secrets.scan_history(inventory.root, known)
        for finding in old:
            finding.fingerprint = fingerprint(finding.file, finding.rule, finding.code, finding.symbol)
        result.findings += old
        if trouble:
            result.notes.append(f"The git history was not searched completely. {trouble}")
        tell("history", 1, 1)

    if generated:  # a comment says so, and a comment is easy to write
        result.findings = [f for f in result.findings
                           if f.file not in generated or sev_rank(f.severity) >= sev_rank("high")]
        named = ", ".join(sorted(generated)[:3]) + (f" and {len(generated) - 3} more" if len(generated) > 3 else "")
        result.notes.append(f"{plural(len(generated), 'file')} marked as generated: scanned for serious defects, but not given "
                            f"to an agent ({named}).")
    result.findings, result.unlisted = _finish(result.findings, inventory, config, changed)
    for path, more in Counter(f.file for f in result.unlisted).items():
        result.notes.append(f"{path} has {MOST_IN_A_FILE + more} findings. The {MOST_IN_A_FILE} most serious are listed.")
    result.seconds = time.monotonic() - started
    return result


def _run_chunks(root: str, chunks: list, size: int):
    """Bound in-flight results and only retry undelivered chunks if a process fails."""
    workers = memory.parallelism(min(6, os.cpu_count() or 2, len(chunks)))
    delivered = set()
    if workers > 1 and size > 2 * CHUNK_BYTES:
        try:
            with ProcessPoolExecutor(max_workers=workers) as pool:
                pending = {pool.submit(_scan_chunk, root, chunks[i]): i for i in range(workers)}
                for next_index in range(workers, len(chunks) + workers):
                    job = next(as_completed(pending))
                    index = pending.pop(job)
                    result = job.result()
                    delivered.add(index)
                    yield index, result
                    if next_index < len(chunks):
                        pending[pool.submit(_scan_chunk, root, chunks[next_index])] = next_index
            return
        except (OSError, BrokenProcessPool, RuntimeError):
            pass  # no child processes allowed here: do it in this one
    for index, chunk in enumerate(chunks):
        if index not in delivered:
            yield index, _scan_chunk(root, chunk)


def _finish(
    findings: list[Finding], inventory: Inventory, config: Config, changed: dict[str, list[tuple[int, int]]] | None,
) -> tuple[list[Finding], list[Finding]]:
    """What is reported, and what a file has beyond that."""
    baseline = suppress.load_baseline(inventory.root) if config.trust else []
    kept: dict[str, Finding] = {}
    path, lines = "", []
    for finding in sorted(findings, key=lambda f: (f.file, f.line)):
        if any(fnmatch.fnmatch(finding.rule, rule) for rule in config.disabled_rules):
            continue
        if finding.rule in config.rule_severity:
            finding.severity = config.rule_severity[finding.rule]
            finding.score = patterns.SEVERITY_SCORE[finding.severity]
        if changed is not None and not touches(finding, changed):
            continue
        if config.trust:
            if finding.file != path:
                path = finding.file
                lines = inventory.text(path).split("\n") if path in inventory.files else []
            finding.suppressed = suppress.reason(finding, lines, baseline)
        first = kept.setdefault(finding.fingerprint, finding)
        if first is not finding:
            if first.suppressed and not finding.suppressed:
                kept[finding.fingerprint] = finding  # an ignore on one line does not cover the next
            elif not finding.suppressed:
                first.duplicates.append(finding.location)
    # Only now is it known which ones count, so none of those makes way for one that does not.
    count: Counter = Counter()
    beyond: set[str] = set()
    for finding in sorted(kept.values(), key=lambda f: (bool(f.suppressed), -sev_rank(f.severity))):
        count[finding.file] += 1
        if count[finding.file] > MOST_IN_A_FILE:
            beyond.add(finding.fingerprint)
    return [f for f in kept.values() if f.fingerprint not in beyond], [f for f in kept.values() if f.fingerprint in beyond]


# -- what can be found ----------------------------------------------------

@dataclass(frozen=True, slots=True)
class Entry:
    id: str
    title: str
    lens: str
    cwe: str
    severity: str
    why: str = ""
    fix: str = ""


def catalog() -> list[Entry]:
    """Every built-in rule, for ``spectra rules`` and the SARIF rule list."""
    from spectra_audit.core import cvss

    entries = []
    for name, info in flow.spec()["classes"].items():
        entries.append(Entry(
            f"flow-{name}", info["title"].format(source="untrusted input"), info["lens"], info["cwe"],
            cvss.severity_for(cvss.base_score(info["cvss"])), info["impact"], info["fix"],
        ))
    for kind in secrets.KINDS:
        entries.append(Entry(f"secret-{kind.id}", f"{kind.name} in the source", "crypto-secrets", "CWE-798",
                             kind.severity, "Anyone who can read the code can use this credential.", secrets.FIX))
    entries.append(Entry("secret-hardcoded", "Hard-coded credential", "crypto-secrets", "CWE-798", "high",
                         "Anyone who can read the code can use this credential.", secrets.FIX))
    entries += [Entry(r.id, r.title, r.lens, r.cwe, r.severity, r.why, r.fix) for r in patterns.rules()]
    return sorted(entries, key=lambda e: (e.lens, SEVERITIES.index(e.severity), e.id))
