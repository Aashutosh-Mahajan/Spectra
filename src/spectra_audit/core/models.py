"""The data every stage of an audit passes along."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field, fields
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: len(SEVERITIES) - i for i, name in enumerate(SEVERITIES)}  # critical=5 … info=1
CONFIDENCES = ("high", "medium", "low")

# Where a finding stands.
#   open       reported, nobody has tried to refute it yet
#   confirmed  an independent pass tried to refute it and could not
#   uncertain  the independent pass could not settle it
#   refuted    the independent pass showed it is not exploitable
STATUSES = ("open", "confirmed", "uncertain", "refuted")


def sev_rank(severity: str) -> int:
    return SEVERITY_RANK.get(severity, 0)


@dataclass(slots=True)
class Step:
    """One hop on the path from untrusted input to the dangerous operation."""

    file: str
    line: int
    note: str = ""


@dataclass(slots=True)
class Finding:
    """A defect with the evidence that supports it."""

    title: str
    severity: str
    file: str
    line: int
    lens: str
    id: str = ""
    fingerprint: str = ""
    end_line: int = 0
    code: str = ""
    symbol: str = ""
    cwe: str = ""
    cvss: str = ""
    score: float = 0.0
    confidence: str = "medium"
    status: str = "open"
    source: str = "static"  # static | agent
    rule: str = ""
    description: str = ""
    impact: str = ""
    scenario: str = ""
    fix: str = ""
    trace: list[Step] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    unit: str = ""
    agent: str = ""
    verdict: str = ""        # the verifier's reasoning
    verified_by: str = ""
    suppressed: str = ""     # why it does not count: "baseline", or the inline ignore's reason
    duplicates: list[str] = field(default_factory=list)
    same_as: str = ""        # fingerprint of the finding this one was folded into
    lead: str = ""           # what the scan had said, when it rated the defect higher than the reviewer who reported it
    earlier: bool = False    # in code that the audited change does not touch
    package: dict[str, Any] = field(default_factory=dict)  # dependency findings only

    @property
    def counts(self) -> bool:
        """Whether this finding belongs in totals and in the CI gate."""
        return self.status != "refuted" and not self.suppressed

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}" if self.line else self.file

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in ("", [], {}, None) and v is not False}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        known = {f.name for f in fields(cls)}
        clean = {k: v for k, v in data.items() if k in known}
        clean["trace"] = [Step(**s) if isinstance(s, dict) else s for s in clean.get("trace", [])]
        return cls(**clean)


@dataclass(slots=True)
class FileInfo:
    """One audited file. ``path`` is repo-relative with forward slashes."""

    path: str
    size: int
    lines: int
    lang: str
    sha: str
    kind: str = "source"  # source test config infra ci manifest lockfile docs data generated
    risk: int = 0
    signals: dict[str, int] = field(default_factory=dict)  # lens id -> relevance

    @property
    def dir(self) -> str:
        return self.path.rsplit("/", 1)[0] if "/" in self.path else ""


@dataclass(slots=True)
class Target:
    """A file, or a slice of one, that a session must read."""

    path: str
    start: int = 1
    end: int = 0

    def __str__(self) -> str:
        return f"{self.path}:{self.start}-{self.end}" if self.start > 1 or self.end else self.path


@dataclass(slots=True)
class Unit:
    """One agent session's worth of work."""

    id: str
    kind: str  # hunt | verify | synthesize
    lenses: list[str] = field(default_factory=list)
    targets: list[Target] = field(default_factory=list)
    candidates: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    title: str = ""
    status: str = "pending"  # pending running done failed skipped cached
    lines: int = 0
    risk: int = 0
    attempts: int = 0
    note: str = ""
    session: str = ""
    started: float = 0.0
    finished: float = 0.0
    usage: dict[str, float] = field(default_factory=dict)
    key: str = ""
    entries: list[Step] = field(default_factory=list)        # entry points the session must account for
    answers: dict[str, str] = field(default_factory=dict)    # what it said about them, by path:line
    unasked: int = 0         # entry points beyond what one session can account for
    also: list[str] = field(default_factory=list)            # findings it reported that another session had recorded
    early: bool = False      # it was closed although files were unread or entry points open

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Unit:
        known = {f.name for f in fields(cls)}
        clean = {k: v for k, v in data.items() if k in known}
        clean["targets"] = [Target(**t) if isinstance(t, dict) else t for t in clean.get("targets", [])]
        clean["entries"] = [Step(**s) if isinstance(s, dict) else s for s in clean.get("entries", [])]
        return cls(**clean)


def squash(code: str) -> str:
    return re.sub(r"\s+", "", code)


def fingerprint(path: str, cwe_or_rule: str, code: str, symbol: str = "", nth: int = 0) -> str:
    """Identity of a finding that survives line shifts and reformatting."""
    basis = "\x1f".join((path, cwe_or_rule.lower(), symbol, squash(code)[:400], str(nth)))
    return hashlib.sha256(basis.encode()).hexdigest()[:20]


def order(findings: list[Finding]) -> list[Finding]:
    """Most urgent first, and stable between runs."""
    weight = {"confirmed": 0, "open": 1, "uncertain": 2, "refuted": 3}
    conf = {"high": 0, "medium": 1, "low": 2}
    return sorted(
        findings,
        key=lambda f: (
            -sev_rank(f.severity), weight.get(f.status, 1), -f.score, conf.get(f.confidence, 1), f.file, f.line, f.title,
        ),
    )
