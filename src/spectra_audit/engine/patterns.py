"""Pattern rules: one regex, plus the context that decides whether it matters."""

from __future__ import annotations

import math
import re
import time
from bisect import bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from spectra_audit.core.models import SEVERITIES, Finding
from spectra_audit.core.paths import any_match

# A balanced argument list, up to four levels deep, without backtracking.
_ARGS = r"(?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*?"
SEVERITY_SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    lens: str
    severity: str
    why: str
    fix: str
    cwe: str = ""
    confidence: str = "medium"
    langs: frozenset[str] = frozenset()
    files: tuple[str, ...] = ()
    pattern: re.Pattern[str] | None = None
    unless: re.Pattern[str] | None = None
    near: int = 0
    unless_file: re.Pattern[str] | None = None
    requires_file: re.Pattern[str] | None = None
    unless_path: re.Pattern[str] | None = None
    raw: bool = False
    tests: bool = False
    bad: tuple[str, ...] = ()
    ok: tuple[str, ...] = field(default=())

    @classmethod
    def load(cls, data: dict[str, Any]) -> Rule:
        body = dict(data)
        for key in ("pattern", "unless", "unless_file", "requires_file", "unless_path"):
            if key in body:
                text = body[key].replace("%ARGS%", _ARGS)
                body[key] = re.compile(text, re.MULTILINE)
        body["langs"] = frozenset(body.get("langs", ()))
        for key in ("files", "bad", "ok"):
            body[key] = tuple(body.get(key, ()))
        rule = cls(**body)
        if rule.severity not in SEVERITIES:
            raise ValueError(f"{rule.id}: unknown severity {rule.severity!r}")
        return rule


@lru_cache(maxsize=1)
def rules() -> tuple[Rule, ...]:
    """Every built-in pattern rule, in file order."""
    folder = resources.files("spectra_audit").joinpath("rules")
    found: list[Rule] = []
    for entry in sorted(folder.iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".yaml") and entry.name != "taint.yaml":
            found.extend(Rule.load(item) for item in yaml.safe_load(entry.read_text("utf-8")))
    seen: set[str] = set()
    for rule in found:
        if rule.id in seen:
            raise ValueError(f"duplicate rule id {rule.id}")
        seen.add(rule.id)
    return tuple(found)


@lru_cache(maxsize=256)
def _for_lang(lang: str) -> tuple[Rule, ...]:
    return tuple(r for r in rules() if lang in r.langs and r.pattern is not None)


@lru_cache(maxsize=1)
def by_id() -> dict[str, Rule]:
    return {r.id: r for r in rules()}


MAX_LINE = 1_000        # longer lines are data or minified code
_LONG = re.compile(rf"[^\n]{{{MAX_LINE + 1}}}")


def _short(text: str) -> str:
    """The text with overlong lines blanked: rules look at whole lines, and their time grows with the square of the length."""
    if not _LONG.search(text):
        return text
    return "\n".join(" " * len(row) if len(row) > MAX_LINE else row for row in text.split("\n"))


def scan_text(path: str, lang: str, raw: str, code: str, is_test: bool = False, until: float = math.inf) -> list[Finding]:
    """Run every rule that applies, or as many as fit until that time. ``code`` is ``raw`` with comments blanked."""
    applicable = [
        r for r in _for_lang(lang)
        if (not is_test or r.tests) and (not r.files or any_match(path, r.files))
        and not (r.unless_path and r.unless_path.search(path))
    ]
    if not applicable:
        return []
    if len(code) != len(raw):
        code = raw  # offsets must line up
    raw_lines = raw.split("\n")
    raw, code = _short(raw), _short(code)
    starts = [0]
    for m in re.finditer("\n", raw):
        starts.append(m.end())
    found: list[Finding] = []
    for rule in applicable:
        if time.monotonic() > until:
            break
        text = raw if rule.raw else code
        if rule.requires_file and not rule.requires_file.search(raw):
            continue
        assert rule.pattern is not None
        last = -1
        for match in rule.pattern.finditer(text):
            # Report the line where the match has its first visible character.
            offset = match.start() + (len(match.group(0)) - len(match.group(0).lstrip()))
            line = bisect_right(starts, offset)
            if line == last:
                continue
            end = bisect_right(starts, max(match.start(), match.end() - 1))
            if rule.unless:
                window = "\n".join(raw_lines[max(0, line - 1 - rule.near): end + rule.near])
                if rule.unless.search(window):
                    continue
            if rule.unless_file and rule.unless_file.search(raw):
                break
            last = line
            found.append(Finding(
                title=rule.title, severity=rule.severity, score=SEVERITY_SCORE[rule.severity], file=path, line=line,
                end_line=end if end > line else 0, lens=rule.lens, cwe=rule.cwe, rule=rule.id,
                confidence=rule.confidence, code="\n".join(raw_lines[line - 1:min(end, line + 5)]),
                description=rule.why, fix=rule.fix,
            ))
            if sum(1 for f in found if f.rule == rule.id) >= 25:
                break
    return found
