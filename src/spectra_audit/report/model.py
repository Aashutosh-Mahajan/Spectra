"""Everything a report says, gathered once from the run record."""

from __future__ import annotations

import time
from collections.abc import Container, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from spectra_audit import skills
from spectra_audit.audit import judge
from spectra_audit.audit.stages import config_of, final_findings
from spectra_audit.core.inventory import read_text
from spectra_audit.core.models import FileInfo, Finding, Unit
from spectra_audit.core.store import Store, overlap
from spectra_audit.core.text import one_line, plural
from spectra_audit.engine import secrets


@dataclass(slots=True)
class LensCoverage:
    """How much of what a lens should look at was opened by a session using it."""

    id: str
    name: str
    hue: str
    planned: int = 0
    read: int = 0
    findings: int = 0

    @property
    def share(self) -> float:
        return self.read / self.planned if self.planned else 0.0


@dataclass(slots=True)
class Entry:
    """A place where input from outside comes in, and what the reviewer says about it."""

    file: str
    line: int
    code: str = ""
    said: str = ""
    findings: list[str] = field(default_factory=list)

    @property
    def place(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass(slots=True)
class Report:
    run_id: str
    name: str
    version: str
    started: float
    seconds: float
    complete: bool
    depth: str
    agent: str
    model: str
    verifier: str
    diff: str
    git: dict[str, str]
    brief: dict[str, Any]
    findings: list[Finding]
    refuted: list[Finding]
    suppressed: list[Finding]
    counts: dict[str, int]
    gate: judge.Gate
    units: list[Unit]
    lenses: list[LensCoverage]
    lines_in_scope: int
    lines_read: int
    files_in_scope: int
    files_read: int
    left_out: dict[str, Any]
    skipped: dict[str, int]
    protected: int
    packages: int
    notes: list[str]
    ended: str = ""  # why the audit stopped before its work was done
    summary: dict[str, Any] = field(default_factory=dict)
    entries: list[Entry] = field(default_factory=list)
    partly: list[str] = field(default_factory=list)  # very long lines that no session saw to their end
    usage: dict[str, float] = field(default_factory=dict)
    source: dict[tuple[str, int], str] = field(default_factory=dict)  # code at each trace step

    @property
    def reviewed(self) -> bool:
        """Whether agents took part, as opposed to a static scan alone."""
        return any(u.kind == "hunt" for u in self.units)

    @property
    def headline(self) -> str:
        """One sentence that is true for this run."""
        total = sum(self.counts.values())
        if not total:
            return "No findings." if self.complete else "No findings so far. The audit did not finish."
        parts = [f"{n} {name}" for name, n in self.counts.items() if n]
        listed = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
        return f"{listed} finding{'s' if total != 1 else ''}."


def lens_coverage(units: list[Unit], files: dict[str, FileInfo], by_unit: dict[str, dict[str, list[tuple[int, int]]]],
                  ) -> list[LensCoverage]:
    """Lines each lens was planned to see and lines its sessions opened, in the order of the lenses."""
    known = skills.lenses()
    found: dict[str, LensCoverage] = {}
    for unit in units:
        if unit.kind != "hunt":
            continue
        planned = read = 0
        for target in unit.targets:
            if (info := files.get(target.path)) is None:
                continue
            last = target.end or info.lines
            planned += last - target.start + 1
            read += overlap(by_unit.get(unit.id, {}).get(target.path, []), target.start, last)
        for lens in unit.lenses:
            entry = found.setdefault(lens, LensCoverage(
                lens, known[lens].name if lens in known else lens, known[lens].hue if lens in known else "#9aa4b2"))
            entry.planned += planned
            entry.read += read
    order = list(known)
    return sorted(found.values(), key=lambda c: order.index(c.id) if c.id in order else len(order))


def _inside(span: Iterable, path: str, line: int) -> bool:
    file, start, end = span
    return file == path and start <= line <= end


def _around(store: Store, entry: Entry) -> tuple[str, int, int]:
    """The function at a place that an agent named."""
    spans = [(start, end) for _, _, _, start, end in store.symbols(file=entry.file) if start - 8 <= entry.line <= end]
    start, end = min(spans, key=lambda s: s[1] - s[0], default=(entry.line, entry.line))
    return entry.file, min(start, entry.line), end


def surface(store: Store, units: list[Unit], findings: list[Finding]) -> list[Entry]:
    """The entry points the sessions answered for, with the findings in the code behind each of them."""
    reach = store.get("reach") or {}
    found = {(s.file, s.line): Entry(s.file, s.line, s.note) for unit in units for s in unit.entries}
    handlers = [(e, span) for e in found.values() for span in reach.get(e.place, {}).get("own", [])]
    answers = [(*place.rpartition(":")[::2], text) for unit in units for place, text in unit.answers.items()]
    # What was said about the exact place counts first, then what was said about a line of its handler.
    for path, number, text in sorted(answers, key=lambda a: (a[0], int(a[1])) not in found):
        key = (path, int(number))
        entry = found.get(key) or next((e for e, span in handlers if _inside(span, *key)), None)
        if entry is None:
            entry = found[key] = Entry(*key)
        entry.said = entry.said or text
    at: dict[str, list[tuple[int, int]]] = {}       # per file: line and number of the finding there
    passed: dict[str, list[tuple[int, int]]] = {}   # the same for the steps of its path
    for number, finding in enumerate(findings):
        at.setdefault(finding.file, []).append((finding.line, number))
        for step in finding.trace:
            passed.setdefault(step.file, []).append((step.line, number))
    for entry in found.values():
        code = reach.get(entry.place) or {"own": [_around(store, entry)], "calls": []}
        spots = [(span, at) for span in [*code["own"], *code["calls"]]] + [(span, passed) for span in code["own"]]
        hit = {n for (path, start, end), table in spots for line, n in table.get(path, ()) if start <= line <= end}
        entry.findings = [findings[n].id for n in sorted(hit)]
    return sorted(found.values(), key=lambda e: (e.file, e.line))


def load(store: Store, run_id: str) -> Report:
    config = config_of(store)
    everything = final_findings(store)
    files = store.files()
    units = store.units()
    lenses = lens_coverage(units, files, store.coverage_by_unit())
    scope = {t.path: files[t.path].lines for u in units if u.kind == "hunt" for t in u.targets if t.path in files}
    live = [f for f in everything if f.counts]
    for entry in lenses:
        entry.findings = sum(f.lens == entry.id for f in live)

    opened = {p: sum(min(e, files[p].lines) - s + 1 for s, e in r) for p, r in store.coverage().items() if p in files}
    usage: dict[str, float] = {}
    for unit in units:
        for key, value in unit.usage.items():
            usage[key] = usage.get(key, 0) + value
    cuts = {place for unit in units for place in store.get(f"cut:{unit.id}", {})}
    seen = store.coverage()
    partly = [p for p in sorted(cuts) if not overlap(seen.get(p.rpartition(":")[0], []), *[int(p.rpartition(":")[2])] * 2)]
    notes = list(store.get("notes", []))
    if edited := store.get("edited"):
        notes.append(f"{plural(len(edited), 'file')} changed while the audit ran, so what is said about "
                     f"{'it' if len(edited) == 1 else 'them'} may not fit: {', '.join(edited[:5])}.")
    started = store.get("started", 0.0)
    config_root = store.get("root", "")
    return Report(
        run_id=run_id, name=store.get("name", ""), version=store.get("version", ""), started=started,
        seconds=(store.get("finished") or time.time()) - started, complete=store.get("stage") == "done"
        and not any(u.early or u.status in ("failed", "skipped", "pending", "running") for u in units),
        depth=config.depth, agent=store.get("agent", ""), model=store.get("model", ""),
        verifier=store.get("verifier", ""), diff=store.get("diff", ""), git=store.get("git", {}),
        brief=store.get("brief", {}), findings=live, refuted=[f for f in everything if f.status == "refuted"],
        suppressed=[f for f in everything if f.suppressed and f.status != "refuted"], counts=judge.counts(everything),
        gate=judge.gate(everything, config), units=units, lenses=lenses, entries=surface(store, units, live),
        lines_in_scope=sum(scope.values()), lines_read=sum(min(opened.get(p, 0), n) for p, n in scope.items()),
        files_in_scope=len(scope), files_read=sum(1 for p in scope if opened.get(p)),
        left_out=store.get("left_out", {}), skipped=store.get("skipped", {}), protected=store.get("protected", 0),
        packages=store.get("packages", 0), notes=[one_line(n) for n in notes], partly=partly,
        summary=store.get("summary", {}) or {}, usage=usage,
        source=_source(Path(config_root), everything, files) if config_root else {}, ended=_ending(store.get("halt")),
    )


_ENDINGS = {
    "login": "{0} is not signed in", "limit": "{0} reached its usage limit", "model": "{0} does not accept this model",
    "missing": "{0} is not installed", "crash": "{0} kept failing", "busy": "The service behind {0} is not answering",
    "stopped": "The audit was stopped before it finished",
}


def _ending(halt: dict[str, str] | None) -> str:
    """One or two sentences about why the audit ended early."""
    if not halt:
        return ""
    text = _ENDINGS.get(halt["reason"], "{0} could not finish").format(halt["agent"])
    said = one_line(halt.get("detail", ""), 300) if halt["reason"] != "stopped" else ""
    return f"{text}: {said if said.endswith(('.', '!', '?')) else said + '.'}" if said else f"{text}."


def _source(root: Path, findings: list[Finding], files: Container[str]) -> dict[tuple[str, int], str]:
    """The line of code at every trace step, with credentials masked."""
    wanted: dict[str, set[int]] = {}
    for finding in findings:
        for step in finding.trace:
            if step.file in files:
                wanted.setdefault(step.file, set()).add(step.line)
    found = {}
    for path, numbers in wanted.items():
        try:
            rows = secrets.redact(read_text(root / path)).split("\n")
        except OSError:
            continue
        for number in numbers:
            if 0 < number <= len(rows):
                found[(path, number)] = rows[number - 1].strip()[:220]
    return found
