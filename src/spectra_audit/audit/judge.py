"""Deciding what the audit says: duplicates merged, accepted findings set aside, the gate."""

from __future__ import annotations

from dataclasses import dataclass, field

from spectra_audit.audit.plan import wants_agent
from spectra_audit.core.config import Config
from spectra_audit.core.models import CONFIDENCES, Finding, order, sev_rank
from spectra_audit.core.store import Store

# Weaknesses that are a path from input to effect, so the report must show the path.
FLOW_CWES = frozenset({
    "CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-77", "CWE-78", "CWE-79", "CWE-88", "CWE-89", "CWE-90", "CWE-93", "CWE-94",
    "CWE-95", "CWE-502", "CWE-601", "CWE-611", "CWE-643", "CWE-917", "CWE-918", "CWE-943", "CWE-1321", "CWE-1336",
})
# Weaknesses that different reviewers file the same defect under.
_ALIKE = [
    {"CWE-862", "CWE-863", "CWE-639", "CWE-284", "CWE-285", "CWE-306", "CWE-287"},
    {"CWE-94", "CWE-95", "CWE-96", "CWE-1336"},
    {"CWE-77", "CWE-78", "CWE-88"},
    {"CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-73"},
    {"CWE-362", "CWE-367", "CWE-662"},
    {"CWE-798", "CWE-321", "CWE-259", "CWE-522", "CWE-1188", "CWE-538"},
    {"CWE-400", "CWE-770", "CWE-1333", "CWE-834"},
    {"CWE-200", "CWE-209", "CWE-359", "CWE-532"},
    {"CWE-862", "CWE-863", "CWE-639", "CWE-359"},
    {"CWE-119", "CWE-120", "CWE-125", "CWE-787"},
    {"CWE-755", "CWE-391", "CWE-390", "CWE-703"},
]


def same_weakness(one: str, two: str) -> bool:
    return one == two or any(one in group and two in group for group in _ALIKE)


def _sink(finding: Finding) -> tuple[str, int] | None:
    """A reviewer may append the change that made the reported operation reachable."""
    if not finding.trace:
        return None
    first, last = finding.line - 2, max(finding.line, finding.end_line) + 2
    for step in reversed(finding.trace):
        if step.file == finding.file and first <= step.line <= last:
            return step.file, step.line
    last_step = finding.trace[-1]
    return last_step.file, last_step.line


def same_defect(a: Finding, b: Finding) -> bool:
    """Two reports of one root cause."""
    if a.file != b.file or not same_weakness(a.cwe, b.cwe):
        return False
    first_a, last_a = a.line, max(a.end_line, a.line)
    first_b, last_b = b.line, max(b.end_line, b.line)
    if first_a <= last_b + 2 and first_b <= last_a + 2:
        return True
    if not {a.cwe, b.cwe} <= FLOW_CWES:
        return False  # two routes may forget different checks and still end in the same helper
    # The same sink, reached from two places.
    return bool(a.trace and b.trace and _sink(a) == _sink(b))


def same_place(a: Finding, b: Finding) -> bool:
    """Whether two reports point at the same lines, whatever they say about them."""
    return a.file == b.file and a.line <= max(b.end_line, b.line) and b.line <= max(a.end_line, a.line)


def is_fact(finding: Finding) -> bool:
    """Whether the scan is sure of this, so that no agent has to judge it."""
    return finding.source == "static" and not finding.suppressed and not wants_agent(finding)


def outranks(one: Finding, two: Finding) -> bool:
    return sev_rank(one.severity) > sev_rank(two.severity)


def _strength(finding: Finding) -> tuple:
    return (
        {"confirmed": 3, "open": 2, "uncertain": 1, "refuted": 0}[finding.status], finding.source == "agent",
        sev_rank(finding.severity), -CONFIDENCES.index(finding.confidence), len(finding.description),
    )


def _elsewhere(finding: Finding, twin: Finding) -> list[str]:
    """Where the dropped report points that the kept one does not."""
    if finding.location != twin.location:
        return [finding.location]
    starts = [(f.trace[0].file, f.trace[0].line) for f in (finding, twin) if f.trace]
    if len(starts) == 2 and starts[0] != starts[1]:
        return [f"{finding.trace[0].file}:{finding.trace[0].line}"]
    return []


def folds(finding: Finding, twin: Finding) -> bool:
    """Whether a report may disappear into another one without anything being lost."""
    if finding.package or twin.package or not same_defect(twin, finding):
        return False
    if (finding.status == "refuted") != (twin.status == "refuted") or bool(finding.suppressed) != bool(twin.suppressed):
        return False
    if finding.status == "open" and twin.status != "open" and outranks(finding, twin):
        return False  # the second reviewer rated the twin and said nothing about this one
    for fact, other in ((finding, twin), (twin, finding)):
        if is_fact(fact) and other.source == "agent" and (outranks(fact, other) or not same_place(fact, other)):
            return False
    return True


def inherit(finding: Finding, twin: Finding) -> dict:
    """What the kept report takes over from the dropped one, so that no defect is played down by joining two reports."""
    changes: dict = {}
    rating = {"severity": finding.severity, "score": finding.score, "cvss": finding.cvss}
    if finding.status == "confirmed":
        changes["confidence"] = "high"
        if outranks(finding, twin):
            changes |= rating
    elif finding.source == "static" and twin.source == "agent" and outranks(finding, twin):
        changes["lead"] = twin.lead or f"{finding.severity}: {finding.title}"
    if finding.cvss and not twin.cvss and not outranks(twin, finding) and "lead" not in changes:
        changes |= rating
    if twin.earlier and not finding.earlier and finding.status != "refuted":
        changes["earlier"] = False
        # The way through the change, and then what the kept report is about.
        way = [s for s in finding.trace if not any(s.file == t.file and abs(s.line - t.line) <= 2 for t in twin.trace)]
        changes["trace"] = [*way, *twin.trace]
    return changes


def merge(findings: list[Finding]) -> tuple[list[Finding], list[tuple[Finding, Finding]]]:
    """Fold duplicates into the strongest report. Returns the survivors and the (dropped, kept) pairs."""
    kept: dict[str, list[Finding]] = {}  # by file, since duplicates share theirs
    dropped = []
    for finding in sorted(findings, key=_strength, reverse=True):
        beside = kept.setdefault(finding.file, [])
        # An old way to a defect and one that the change opens are judged, and rated by the gate, on their own.
        twin = next((k for k in beside if k.earlier == finding.earlier and folds(finding, k)), None)
        if twin is None:
            beside.append(finding)
            continue
        for place in _elsewhere(finding, twin):
            if place not in twin.duplicates:
                twin.duplicates.append(place)
        if twin.status != "refuted" and finding.unit != twin.unit and twin.confidence != "high":
            twin.confidence = "high"  # two independent reports of the same defect
        if twin.status != "refuted":
            for name, value in inherit(finding, twin).items():
                setattr(twin, name, value)
        dropped.append((finding, twin))
    return [finding for beside in kept.values() for finding in beside], dropped


def fold(store: Store, finding: Finding, twin: Finding) -> None:
    """Drop ``finding`` in favour of ``twin``, which describes the same defect."""
    places = [*twin.duplicates, *(p for p in _elsewhere(finding, twin) if p not in twin.duplicates)]
    changes = inherit(finding, twin)
    waiting = any(twin.id in u.findings for u in store.units(kind="verify") if u.status in ("pending", "running"))
    if finding.status == "confirmed" and not waiting:
        changes["status"] = "confirmed"  # nobody else will look at the twin, and this verdict covers it
    store.update_finding(finding.id, state="merged", same_as=twin.fingerprint)
    store.update_finding(twin.id, duplicates=places, **changes)


def confirmed_as(store: Store, finding: Finding) -> Finding | None:
    """The most serious confirmed finding that was folded into this one."""
    folded = [f for f in store.findings(state="merged", status="confirmed") if f.same_as and f.same_as == finding.fingerprint]
    return max(folded, key=lambda f: (sev_rank(f.severity), f.score), default=None)


_TAKEN_OVER = ("duplicates", "confidence", "severity", "score", "cvss", "lead", "earlier", "trace")


def settle(store: Store) -> list[Finding]:
    """Apply :func:`merge` to the run and return its findings, most urgent first."""
    kept, dropped = merge(store.findings())
    for finding, twin in dropped:
        store.update_finding(finding.id, state="merged")
        store.update_finding(twin.id, **{name: getattr(twin, name) for name in _TAKEN_OVER})
    return order(kept)


@dataclass(slots=True)
class Gate:
    """Whether the build may pass, and why not."""

    passed: bool
    threshold: str
    blocking: list[Finding] = field(default_factory=list)


def gate(findings: list[Finding], config: Config) -> Gate:
    """Findings at or above the threshold that nobody accepted or refuted, in code that the change touches."""
    if config.fail_on == "never":
        return Gate(True, "never")
    enough = CONFIDENCES.index(config.min_confidence)
    blocking = [
        f for f in findings
        if f.counts and not f.earlier and f.status != "uncertain" and sev_rank(f.severity) >= sev_rank(config.fail_on)
        and (f.status == "confirmed" or CONFIDENCES.index(f.confidence) <= enough)
    ]
    return Gate(not blocking, config.fail_on, order(blocking))


def counts(findings: list[Finding]) -> dict[str, int]:
    """Live findings per severity."""
    out = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        if finding.counts:
            out[finding.severity] += 1
    return out
