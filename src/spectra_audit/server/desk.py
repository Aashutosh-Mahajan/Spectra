"""What an auditing agent can do, independent of how it is connected.

Every method returns the text the agent reads. A call that cannot be carried
out raises :class:`Refusal`, whose message says what to do instead. The desk
is also where claims meet evidence: a report is only stored when its file,
quote and trace match the code the agent has actually read.
"""

from __future__ import annotations

import re
import sys
import threading
import time
from collections import OrderedDict
from pathlib import Path

from spectra_audit import skills
from spectra_audit.audit import judge, plan, recon, stages
from spectra_audit.audit.judge import FLOW_CWES
from spectra_audit.core import cvss, paths
from spectra_audit.core.inventory import CODE_LANGS, decode, digest
from spectra_audit.core.models import (
    CONFIDENCES,
    SEVERITIES,
    FileInfo,
    Finding,
    Step,
    Unit,
    fingerprint,
    order,
    sev_rank,
    squash,
)
from spectra_audit.core.store import Store, merge_ranges, overlap
from spectra_audit.core.text import one_line, plural
from spectra_audit.engine import secrets
from spectra_audit.engine.patterns import SEVERITY_SCORE
from spectra_audit.server.pager import REPLY_LIMIT, size

LINE_LIMIT = 600         # characters of a line that are shown among others
MUST_SEE = 20_000        # characters of a longer line that a session has to ask for before it is done
AT_ONCE = 40             # files in one reply
NAMED = 20               # files named in one suggestion
BEFORE = 6_000           # characters of removed code in an assignment
SEARCH_SECONDS = 10
CACHE_BYTES = 4 * 2**20  # per cache, including the line objects

_PLACE = re.compile(r"\s*(?:\d+[.)]\s+|[-*]\s+)?`?([^\s:`][^:`]*?):(\d+)(?:-\d+)?`?\s*(?:[-—–:>→]+\s*)?(.*)", re.DOTALL)

_RUN = re.compile(r"(?<![\w+/=\-])[\w+/=\-]{200,}|(?<!\s)\s{40,}")
_LEFT_OUT = re.compile(r"…\[\d+(?:characters|spaces)\]…|…\[\d+morecharacters.*|^…")  # the marks for it, without spaces
_CUT_MARK = re.compile(r"…(?:\[[^\]]*\]?)?$")  # one that ends where the shown text was cut

# Somebody gets at what is not theirs, so there is an attacker to rate.
ACCESS_CWES = frozenset({
    "CWE-200", "CWE-284", "CWE-285", "CWE-287", "CWE-306", "CWE-352", "CWE-359", "CWE-639", "CWE-862", "CWE-863",
})
# Lenses whose findings may have no attacker, and then no CVSS vector.
NO_VECTOR_NEEDED = frozenset({"reliability", "data", "logic", "infra", "pipeline"})


class Refusal(Exception):
    """The call was understood but not carried out. The message tells the agent what to do."""


def condense(row: str) -> str:
    """A long line without the middle of its literals and gaps, so that code behind them stays in view."""
    def shorter(match: re.Match[str]) -> str:
        run = match.group()
        return f" …[{len(run)} spaces]… " if run.isspace() else f"{run[:30]}…[{len(run)} characters]…{run[-10:]}"

    return _RUN.sub(shorter, row) if len(row) > LINE_LIMIT else row


def _holds(row: str, parts: list[str]) -> bool:
    """Whether a line has these pieces, in this order. Agents copy long lines as shown, with marks for what is left out."""
    at = 0
    for part in parts:
        at = row.find(part, at)
        if at < 0:
            return False
        at += len(part)
    return True


def find(rx: re.Pattern[str], row: str) -> re.Match[str] | None:
    """The first match in a line. Long ones are searched piece by piece, since the time of a search can grow with the square."""
    if len(row) <= 2_000:
        return rx.search(row)
    row = condense(row)
    pieces = (rx.search(row, at, at + 2_000) for at in range(0, min(len(row), 200_000), 1_800))
    return next((match for match in pieces if match), None)


class _Lines:
    """Line lists by path, forgetting the least recently used when they take too much memory."""

    def __init__(self) -> None:
        self._rows: OrderedDict[str, tuple[list[str], int]] = OrderedDict()
        self._size = 0
        self._guard = threading.Lock()

    def get(self, path: str) -> list[str] | None:
        with self._guard:
            if path not in self._rows:
                return None
            self._rows.move_to_end(path)
            return self._rows[path][0]

    def put(self, path: str, rows: list[str]) -> list[str]:
        size = sys.getsizeof(rows) + sum(map(sys.getsizeof, rows))
        if size > CACHE_BYTES:
            return rows
        with self._guard:
            if path not in self._rows:
                self._rows[path] = (rows, size)
                self._size += size
            while self._size > CACHE_BYTES:
                self._size -= self._rows.popitem(last=False)[1][1]
        return rows


class Desk:
    """One agent's view of one run. Safe to call from several threads.

    With ``unit_id`` it serves a session that has exactly one assignment.
    Without, workers take turns: each worker name holds one unit at a time and
    gets the same one back after a restart.
    """

    def __init__(self, root: Path, store: Store, unit_id: str = "", agent: str = "", limit: int = REPLY_LIMIT) -> None:
        self.root, self.store, self.unit_id, self.agent = root.resolve(), store, unit_id, agent
        self.limit = limit      # bytes of one reply
        self.known = store.files()
        self.outside = stages.outside(store, self.known)
        self._questioned: set[tuple] = set()  # what was asked about once
        self._raw, self._masked = _Lines(), _Lines()
        self._briefed: set[tuple[str, str]] = set()

    # -- shared helpers ---------------------------------------------------

    def _path(self, path: str) -> FileInfo:
        """The audited file an agent means, or a refusal that says why not."""
        try:
            resolved = paths.resolve_inside(self.root, path)
        except paths.PathError as exc:
            raise Refusal(str(exc)) from None
        name = resolved.relative_to(self.root).as_posix()
        info = self.known.get(name)
        if info is None:
            lower = {p.lower(): p for p in self.known}
            if name.lower() in lower:
                return self.known[lower[name.lower()]]
            tail = name.rsplit("/", 1)[-1].lower()
            near = [p for p in self.known if p.lower().endswith("/" + tail) or p.lower() == tail][:4]
            hint = f" Did you mean {', '.join(near)}?" if near else " Use spectra_files to see what is."
            raise Refusal(f"{name} is not part of this audit.{hint}")
        return info

    def _disk(self, path: str) -> list[str]:
        """The file's lines as they are. For matching only: nothing from here is shown."""
        if (rows := self._raw.get(path)) is not None:
            return rows
        try:
            raw = (self.root / path).read_bytes()
        except OSError:
            raise Refusal(f"{path} can no longer be read. It may have been moved during the audit.") from None
        if digest(raw) != self.known[path].sha and self.store.get("stage") != "done":
            with self.store.transaction():  # the report says so, and no later audit may take this result for the scanned file
                self.store.set("edited", sorted({*self.store.get("edited", []), path}))
        text = decode(raw).replace("\r\n", "\n").replace("\r", "\n")
        rows = text.split("\n")
        if rows and rows[-1] == "":
            rows.pop()
        return self._raw.put(path, rows)

    def _lines(self, path: str) -> list[str]:
        """The file's lines with credentials masked. Line numbers match the file on disk."""
        if (rows := self._masked.get(path)) is not None:
            return rows
        rows = self._disk(path)
        text = "\n".join(rows)
        if not text:
            return self._masked.put(path, [])
        masked = secrets.redact(text)
        return self._masked.put(path, rows if masked == text else masked.split("\n"))

    def holds(self, text: str) -> bool:
        """Whether an audited file contains this, spaces and case aside."""
        wanted = squash(text).lower()
        for path in self.known:
            try:
                if wanted in squash("".join(self._disk(path))).lower():
                    return True
            except Refusal:
                continue
        return False

    def _held(self) -> list[Unit]:
        """The units this desk is working on."""
        if self.unit_id:
            unit = self.store.unit(self.unit_id)
            return [unit] if unit else []
        return [u for u in self.store.units(status="running") if u.session.startswith("ui:")]

    def _mine(self, unit: str = "") -> Unit | None:
        """The assignment a call belongs to. While several workers share an audit, each has to say which one is theirs."""
        held = self._held()
        if unit.strip():
            found = next((u for u in held if u.id.lower() == unit.strip().lower()), None)
            if found is None:
                raise Refusal(f"You hold no open assignment {unit}. Call spectra_next.")
            return found
        if len(held) > 1:
            raise Refusal(f"Several assignments are open: {', '.join(u.id for u in held)}. Send the call again with `unit` set "
                          "to the id of yours.")
        return held[0] if held else None

    def _seen(self) -> dict[str, list[tuple[int, int]]]:
        """What the sessions behind this desk have opened, the beginnings of very long lines included."""
        seen = self.store.coverage(self.unit_id)
        for unit in [self.unit_id] if self.unit_id else ["", *(u.id for u in self.store.units())]:
            for place in self.store.get(f"cut:{unit}", {}):
                path, _, line = place.rpartition(":")
                seen[path] = merge_ranges([*seen.get(path, []), (int(line), int(line))])
        return seen

    def _cover(self, unit: Unit | None, path: str, first: int, last: int, cuts: dict[int, tuple[int, int, int]]) -> None:
        """Count lines as read. Of a line that was cut, remember how far the session got, as (from, to, length)."""
        key = unit.id if unit else ""
        if not cuts:
            self.store.cover(key, path, first, last)
            return
        with self.store.transaction():
            open_ = self.store.get(f"cut:{key}", {})
            read = self.store.coverage(key).get(path, []) if key else []
            start = first
            for number, (begin, stop, length) in sorted(cuts.items()):
                place = f"{path}:{number}"
                served = open_.get(place, [0])[0]
                served = max(served, stop) if begin <= served else served
                if served >= length or overlap(read, number, number):
                    open_.pop(place, None)
                    continue
                open_[place] = [served, length]
                if number > start:
                    self.store.cover(key, path, start, number - 1)
                start = number + 1
            if start <= last:
                self.store.cover(key, path, start, last)
            self.store.set(f"cut:{key}", open_)

    def _enclosing(self, path: str, line: int) -> str:
        best = ""
        for name, owner, _, start, end in self.store.symbols(file=path):
            if start <= line <= end:
                best = f"{owner}.{name}" if owner else name
        return best

    def _log(self, unit: Unit | None, kind: str, text: str) -> None:
        self.store.event(unit.id if unit else "", kind, one_line(text, 160))

    # -- the assignment ---------------------------------------------------

    def next(self, worker: str = "main") -> str:
        """The session's assignment. Interactive sessions get the next open one."""
        if self.unit_id:
            unit = self.store.unit(self.unit_id)
            if unit is None:
                raise Refusal(f"Unit {self.unit_id} does not exist in this run.")
            if unit.status == "done":
                return "This assignment is already complete. Reply DONE and stop."
            self._log(unit, "start", unit.title)
            return self._assignment(unit, True)
        if self.store.get("mode") != "interactive":
            raise Refusal("The latest run here was started by the spectra command, not in this session. Call "
                          "spectra_start to begin an audit, or spectra_findings to see its results.")
        session = f"ui:{worker}"
        while True:
            unit = self.store.lease(session)
            if unit is not None:
                first = (worker, unit.kind) not in self._briefed
                self._briefed.add((worker, unit.kind))
                self._log(unit, "start", unit.title)
                shared = worker != "main" or len(self._held()) > 1
                return (f'You hold {unit.id}, and others work on this audit too. Add unit="{unit.id}" to spectra_read, '
                        "spectra_report and spectra_done.\n\n" if shared else "") + self._assignment(unit, first)
            before = self.store.get("stage")
            stage = stages.advance(self.store)
            if stage == "done":
                return self._closing()
            if stage == before:
                return ("Every open unit is being worked on by another worker. When those workers have called "
                        "spectra_done, call spectra_next again.")

    def _assignment(self, unit: Unit, with_role: bool) -> str:
        role = {"hunt": "hunter", "verify": "verifier", "synthesize": "synthesizer"}[unit.kind]
        parts = [skills.role(role)] if with_role else ["Same rules as before."]
        parts.append(f"# Assignment {unit.id}: {unit.title}\n{recon.render(self.store.get('brief'))}")
        if unit.kind == "hunt":
            parts += self._hunt_brief(unit)
        elif unit.kind == "verify":
            parts += self._verify_brief(unit)
        else:
            parts.append(f"{plural(len(unit.findings), 'live finding')}. Start with spectra_findings.")
        return "\n\n".join(p for p in parts if p)

    def _hunt_brief(self, unit: Unit) -> list[str]:
        rows = []
        for target in unit.targets:
            info = self.known[target.path]
            span = f"lines {target.start}-{target.end or info.lines} of {info.lines}" if str(target) != target.path \
                else plural(info.lines, "line")
            rows.append(f"- {target} ({info.lang or info.kind}, {span})")
        quoted = ", ".join(f'"{t}"' for t in unit.targets[:NAMED])
        more = len(unit.targets) - NAMED
        parts = [f"## Read all of these\nspectra_read([{quoted}])" + (f" and then the other {more}" if more > 0 else "") + "\n"
                 + "\n".join(rows), self._change(unit)]
        if unit.entries:
            parts.append(
                "## Entry points to account for\nPass `entry_points` to spectra_done with one line for each: `path:line - who "
                "can call it, which ids or fields they control, what stops misuse`. Add any that are missing here.\n"
                + "\n".join(f"- {e.file}:{e.line} {e.note}" for e in unit.entries)
                + (f"\nThere are {unit.unasked} more in these files. Look at them too; they need no line of their own."
                   if unit.unasked else ""))
        candidates = [f for i in unit.candidates if (f := self.store.finding(i)) and f.status == "open"]
        if candidates:
            parts.append("## Candidates from the static scan\nEach is a lead, not a fact. Report it with its id as "
                         "`candidate`, or dismiss it.\n" + "\n".join(self._candidate(f) for f in candidates))
        here = {t.path for t in unit.targets}
        facts = [f for f in self.store.findings() if f.file in here and f.id not in unit.candidates and f.counts]
        if facts:
            parts.append("## Already recorded\nThese are in the report. Neither report nor dismiss them.\n" + "\n".join(
                f"- {f.id} {f.location} {one_line(f.title, 90)}" for f in facts[:30]))
        langs = {self.known[t.path].lang for t in unit.targets}
        known = skills.lenses()
        parts.append("# Lenses: how to look\n\n" + "\n\n---\n\n".join(
            known[lens].render(langs) for lens in unit.lenses if lens in known))
        return parts

    def _change(self, unit: Unit) -> str:
        """Which lines of the assignment are new, when the audit is about a change."""
        changed = self.store.get("changed")
        if changed is None:
            return ""
        rows, near = [], self.store.get("near", {})
        around = [f"- {t}: {near[t.path]}" for t in unit.targets if t.path in near]
        for path in dict.fromkeys(t.path for t in unit.targets if t.path not in near):
            spans = changed.get(path, [])
            lines = [str(a) if a == b else f"{a}-{b}" for a, b in spans[:40]] + ["and more"] * (len(spans) > 40)
            rows.append(f"- {path}: " + ("all of it" if any(b > 10**8 for _, b in spans) else ", ".join(lines) or "nothing"))
        deleted = self.store.get("deleted", [])
        if deleted:
            rows.append("- deleted: " + ", ".join(deleted[:NAMED])
                        + (f" and {len(deleted) - NAMED} more" if len(deleted) > NAMED else ""))
        origins = [path for path in changed if any(f" {path})" in why or f"({path})" in why for why in near.values())]
        before = self._before([*dict.fromkeys(t.path for t in unit.targets), *deleted, *origins])
        return ("## What changed\nThis audit judges a change. These lines are new or edited, or stand where lines were taken "
                "out:\n" + "\n".join(rows) + (f"\n\nThis is what stood there before:\n{before}\n" if before else "")
                + ("\n\nThese files did not change, but hang together with what did:\n" + "\n".join(around)
                   + "\nCheck whether each still holds: does it rely on a check, a limit or a result that the change took away, "
                     "or can someone reach it now who could not before?\n" if around else "")
                + "\nAsk what the change adds, what it makes reachable, and which check or limit it takes away. Older code "
                "around it is there so that you understand it. If you see a serious defect in that, report it too; Spectra "
                "lists it apart. If a defect shows in older code but the change causes it, put the changed line or the deleted "
                "file in `trace`, or it counts as older.")

    def _before(self, files: list[str]) -> str:
        """The lines that the change took out of these files, as many as fit."""
        taken = self.store.get("taken", {})
        rows, room = [], BEFORE
        for path in dict.fromkeys(files):
            if not (lines := taken.get(path)):
                continue
            last = None
            for at, line in lines:
                line = "-" + condense(line)[:200]
                if (room := room - len(line) - 1) < 0:
                    return "\n".join([*rows, "(and more)"])
                if at != last:
                    rows.append(f"{path}, near line {at}:" if path in self.known else f"{path}, deleted:")
                    last = at
                rows.append(line)
        return "\n".join(rows)

    @staticmethod
    def _candidate(finding: Finding) -> str:
        text = f"- {finding.id} [{finding.severity}] {finding.location} {finding.title} ({finding.lens}, {finding.cwe})"
        if finding.code:
            text += f"\n  code: {one_line(finding.code, 180)}"
        if len(finding.trace) > 1:
            text += "\n  path: " + " → ".join(f"{s.file}:{s.line} {one_line(s.note, 60)}" for s in finding.trace)
        return text

    def _verify_brief(self, unit: Unit) -> list[str]:
        parts = []
        for finding_id in unit.findings:
            finding = self.store.finding(finding_id)
            if finding is None or finding.status != "open":
                continue
            text = self._detail(finding)
            if finding.lead:
                text += f"\nThe scan had rated this {finding.lead}. Decide which rating the code supports."
            if doubt := cvss.unusual(finding.cwe, finding.score):
                text += f"\nScore: {doubt} Correct the vector unless the code shows why this case is different."
            parts.append(text)
        files = [f for i in unit.findings if (finding := self.store.finding(i)) for f in (
            finding.file, *(step.file for step in finding.trace))]
        before = self._before(files)
        return ["## Findings to refute", *parts, f"## What the change took out of these files\n{before}" if before else ""]

    @staticmethod
    def _standing(finding: Finding) -> str:
        """The status in words that mean the same to every reader."""
        if finding.earlier:
            return f"{finding.status}, in code the change does not touch"
        if finding.source == "static" and finding.status == "open" and not finding.verdict:
            return "found by the scan" + ("" if finding.confidence == "high" else ", not reviewed")
        return finding.status

    @classmethod
    def _detail(cls, finding: Finding) -> str:
        rows = [f"### {finding.id} [{finding.severity}] {finding.title}",
                f"Location: {finding.location}" + (f"-{finding.end_line}" if finding.end_line > finding.line else "")
                + (f" in {finding.symbol}" if finding.symbol else ""),
                f"Weakness: {finding.cwe or 'not given'} · lens {finding.lens} · {cls._standing(finding)}"
                + (f" · {finding.cvss}" if finding.cvss else "")]
        if finding.code:
            rows.append(f"Code:\n{finding.code.rstrip()}")
        if finding.trace:
            rows.append("Trace:\n" + "\n".join(f"- {s.file}:{s.line} {s.note}" for s in finding.trace))
        first = "A first reviewer dismissed this, and the scan disagrees. Decide who is right. Their reason"
        for label, value in (("Claim", finding.description), ("Scenario", finding.scenario), ("Impact", finding.impact),
                             ("Fix", finding.fix), (first if finding.status == "open" else "Verdict", finding.verdict)):
            if value:
                rows.append(f"{label}: {value}")
        if finding.duplicates:
            rows.append("Also at: " + ", ".join(finding.duplicates[:10]))
        return "\n".join(rows)

    # -- reading ----------------------------------------------------------

    @staticmethod
    def _split(target: str) -> tuple[str, int, int, int]:
        """``src/db.py:40-120`` or, inside a long line, ``src/db.py:7@600``: path, first line, last line, first character."""
        match = re.fullmatch(r"(.+?):(\d+)(?:@(\d+)|\s*-\s*(\d+))?", target.strip().strip("\"'"))
        if not match:
            return target, 1, 0, 0
        path, start, column, end = match.groups()
        first = max(1, int(start))
        last = first if column else (int(end) if end else first + 60)
        return path, first, last, int(column or 0)

    @staticmethod
    def _part(row: str, begin: int, space: int, path: str, number: int) -> tuple[str, tuple[int, int, int]]:
        """What fits of a line that is too long, how to get the rest, and which part of it that is."""
        begin = min(begin, len(row) - 1)
        piece = row[begin:begin + space]
        if size(piece) > space:
            piece = piece[:max(LINE_LIMIT, len(piece) * space // size(piece))]
        stop = begin + len(piece)
        more = f' …[{len(row) - stop} more characters: spectra_read(["{path}:{number}@{stop}"])]' if stop < len(row) else ""
        return ("…" if begin else "") + piece + more, (begin, stop, len(row))

    def read(self, targets: list[str], unit: str = "") -> str:
        """File contents with line numbers, up to a size every client can take."""
        mine = self._mine(unit)
        if not targets:
            raise Refusal('Name at least one file, for example spectra_read(["src/app.py", "src/db.py:40-120"]).')
        out: list[str] = []
        rest: list[str] = []
        room = self.limit - min(1_500, 200 + sum(len(t) + 4 for t in targets[:AT_ONCE]))  # keeps space for what comes next
        used = 0
        for raw in targets[:AT_ONCE]:
            name, start, end, column = self._split(raw)
            if used >= room:
                rest.append(raw)
                continue
            try:
                info = self._path(name)
                lines = self._lines(info.path)
            except Refusal as exc:
                if len(targets) == 1:
                    raise
                out.append(f"=== {name} ===\n{exc}")
                continue
            total = len(lines)
            if not total:
                out.append(f"=== {info.path} is empty ===")
                self.store.cover(mine.id if mine else "", info.path, 1, max(1, info.lines))
                continue
            if start > total:
                out.append(f"=== {info.path} has only {plural(total, 'line')} ===")
                continue
            end = min(end or total, total)
            rows: list[str] = []
            cuts: dict[int, tuple[int, int, int]] = {}
            for number in range(start, end + 1):
                text = condense(lines[number - 1])
                if len(text) > LINE_LIMIT:  # alone it gets all the space there is
                    space = max(LINE_LIMIT, room - used - 200) if start == end else LINE_LIMIT
                    text, cuts[number] = self._part(text, column, space, info.path, number)
                row = f"{number}|{text}"
                if rows and used + size(row) > room:
                    cuts.pop(number, None)
                    break
                rows.append(row)
                used += size(row) + 1
            last = start + len(rows) - 1
            out.append(f"=== {info.path} lines {start}-{last} of {total} ===\n" + "\n".join(rows))
            used += size(info.path) + 40
            self._cover(mine, info.path, start, last, cuts)
            self._log(mine, "read", f"{info.path}:{start}-{last}")
            if last < end:
                rest.append(f"{info.path}:{last + 1}-{end}")
        rest += targets[AT_ONCE:]
        if rest:
            out.append("Not everything fits in one reply. Next: spectra_read([" + ", ".join(f'"{r}"' for r in rest[:NAMED]) + "])"
                       + (f" and then {len(rest) - NAMED} more of the ones you named" if len(rest) > NAMED else ""))
        return "\n\n".join(out)

    def search(self, pattern: str, glob: str = "", limit: int = 60) -> str:
        """Lines that match a regular expression, grouped by file."""
        if not pattern or len(pattern) > 200:
            raise Refusal("Give a regular expression of 1 to 200 characters.")
        if re.search(r"\([^()]*[+*}][^()]*\)\s*[+*{]", pattern):
            raise Refusal("Repeats inside repeats, such as (a+)+, can hang the search. Write a simpler pattern.")
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            raise Refusal(f"Not a valid regular expression: {exc}. Escape brackets and dots you mean literally.") from None
        limit = max(1, min(limit, 200))
        deadline = time.monotonic() + SEARCH_SECONDS
        out: list[str] = []
        found = searched = 0
        note = ""
        for path, info in self.known.items():
            if info.kind in ("lockfile", "generated") or (glob and not paths.glob_match(path, glob)):
                continue
            if time.monotonic() > deadline:
                note = f"Stopped after {SEARCH_SECONDS} seconds and {searched} files. Narrow it with glob."
                break
            try:
                hits = [n for n, row in enumerate(self._disk(path), 1) if find(rx, row)]
            except Refusal:
                continue
            searched += 1
            if hits and found < limit:
                rows = self._lines(path)
                out.append(path + "\n" + "\n".join(f"  {n}: {self._around(rows[n - 1], rx)}" for n in hits[:limit - found]))
            found += len(hits)
        held = self._held()
        self._log(held[0] if len(held) == 1 else None, "search", pattern)
        if not found:
            return f"No match in {plural(searched, 'file')}" + (f" under {glob}." if glob else ".") + (f" {note}" if note else "")
        if found > limit:
            note = f"Showing {limit} of {found} matching lines. Narrow the pattern or use glob. {note}".strip()
        return "\n".join(out) + (f"\n{note}" if note else "")

    @staticmethod
    def _around(row: str, rx: re.Pattern[str]) -> str:
        """The part of a line where the pattern matches."""
        found = find(rx, row if len(row) <= 2_000 else condense(row))
        row = row if len(row) <= 2_000 else condense(row)
        begin = max(0, found.start() - 60) if found and found.end() > 200 else 0
        return ("…" if begin else "") + one_line(row[begin:], 200)

    def trace(self, name: str, file: str = "") -> str:
        """Where a function is defined, what it calls and every place that mentions it."""
        bare = re.split(r"\s*\(", name.strip())[0]
        owner, _, bare = bare.replace("::", ".").replace("->", ".").rpartition(".")
        bare = bare.lstrip("$@#")
        if not re.fullmatch(r"[A-Za-z_]\w*[!?]?", bare):
            raise Refusal('Give the name of a function, method or variable, for example "get_user" or "UserService.save".')
        definitions = self.store.symbols(bare)
        chosen = [d for d in definitions if not owner or d[1].lower() == owner.split(".")[-1].lower()] or definitions
        if file:
            where = self._path(file).path
            chosen = [d for d in chosen if d[2] == where] or chosen
        out = []
        names = self.store.symbol_names() if chosen else set()
        for symbol, holder, path, start, end in chosen[:6]:
            label = f"{holder}.{symbol}" if holder else symbol
            row = f"defined: {label} at {path}:{start}-{end}"
            body = "\n".join(self._lines(path)[start - 1:end])
            called = sorted({c for c in re.findall(r"\b([A-Za-z_]\w*)\s*\(", body) if c in names and c != symbol})
            links = []
            for callee in called[:14]:
                spots = self.store.symbols(callee)
                if len(spots) <= 3:
                    links.append(f"{callee} ({', '.join(f'{s[2]}:{s[3]}' for s in spots)})")
            if links:
                row += "\n  calls: " + ", ".join(links)
            out.append(row)
        if not chosen:
            out.append(f"No function named {bare} is defined in the audited files. It may come from a library.")
        elif len(chosen) > 6:
            out.append(f"and {len(chosen) - 6} more definitions; pass file to choose one")
        inside = {(d[2], d[3]) for d in chosen}
        rx = re.compile(rf"(?<![\w$]){re.escape(bare)}(?![\w])")
        uses: list[str] = []
        total = 0
        deadline = time.monotonic() + SEARCH_SECONDS
        for path, info in self.known.items():
            if info.lang not in CODE_LANGS and info.kind not in ("config", "infra", "ci"):
                continue
            if time.monotonic() > deadline:
                break
            try:
                rows = self._disk(path)
            except Refusal:
                continue
            masked = None
            for number, row in enumerate(rows, 1):
                if bare not in row or (path, number) in inside or not find(rx, row):
                    continue
                total += 1
                if len(uses) < 40:
                    scope = self._enclosing(path, number)
                    if masked is None:
                        masked = self._lines(path)
                    uses.append(f"  {path}:{number}" + (f" in {scope}" if scope else "")
                                + f": {self._around(masked[number - 1], rx)}")
        out.append(f"used at {plural(total, 'place')}:\n" + "\n".join(uses) if uses else "used nowhere else in the audited files")
        if total > len(uses):
            out.append(f"(first {len(uses)} shown)")
        held = self._held()
        self._log(held[0] if len(held) == 1 else None, "trace", bare)
        return "\n".join(out)

    def files(self, glob: str = "", page: int = 1) -> str:
        """The audited files, with size and kind."""
        names = [p for p in self.known if not glob or paths.glob_match(p, glob)]
        if not names:
            raise Refusal(f"No audited file matches {glob!r}.")
        size = 200
        pages = (len(names) - 1) // size + 1
        page = max(1, min(page, pages))
        rows = [f"{p} ({self.known[p].lines}{'' if self.known[p].kind == 'source' else ', ' + self.known[p].kind})"
                for p in names[(page - 1) * size:page * size]]
        head = f"{plural(len(names), 'file')} (lines, kind)" + (f", page {page} of {pages}" if pages > 1 else "")
        return head + "\n" + "\n".join(rows)

    # -- findings ---------------------------------------------------------

    def _quote(self, info: FileInfo, line: int, end_line: int, code: str) -> tuple[int, int]:
        """The line range where ``code`` really is, nearest to where the agent said."""
        rows = [re.sub(r"^\s*\d+\|", "", row) for row in code.strip("\n").split("\n")]
        wanted = [parts for row in rows if (parts := [p for p in _LEFT_OUT.split(squash(row)) if p.strip(".…")])]
        if not wanted:
            raise Refusal("Pass the offending lines as `code`, copied exactly from spectra_read.")
        actual = [squash(row) for row in self._lines(info.path)]
        spots = [n for n, row in enumerate(actual, 1) if _holds(row, wanted[0])]
        spots.sort(key=lambda n: abs(n - line))
        for start in spots[:200]:
            at, matched = start, 1
            for parts in wanted[1:]:
                step = next((k for k in range(at + 1, min(at + 6, len(actual) + 1)) if _holds(actual[k - 1], parts)), 0)
                if not step:
                    break
                at, matched = step, matched + 1
            if matched == len(wanted):
                return start, at
        first, last = max(1, line - 2), min(len(actual), max(line, end_line) + 2)
        lines = self._lines(info.path)
        rows = [(n, condense(lines[n - 1])[:200]) for n in range(first, last + 1)]
        shown = "\n".join(f"{n}|{_CUT_MARK.sub('', row)}" for n, row in rows)
        raise Refusal(f"`code` does not appear in {info.path}. These are the lines around {line}:\n{shown}\n"
                      "Copy the lines exactly, or correct the file and line.")

    def _steps(self, trace: list[str]) -> list[Step]:
        steps = []
        for raw in trace:
            match = _PLACE.match(raw)
            if not match:
                raise Refusal(f"Write each trace step as `path:line - what happens there`. This one is not: {one_line(raw, 120)}")
            name, line = match.group(1).strip().replace("\\", "/").removeprefix("./"), int(match.group(2))
            if name in self.outside:  # nothing to look up there
                steps.append(Step(name, max(1, line), one_line(match.group(3), 200)))
                continue
            info = self._path(name)
            if not 1 <= line <= max(1, len(self._lines(info.path))):
                raise Refusal(f"Trace step {info.path}:{line} is past the end of the file.")
            steps.append(Step(info.path, line, one_line(match.group(3), 200)))
        return steps

    def _rate(self, lens: str, cwe: str, vector: str, severity: str) -> tuple[str, float, str]:
        """(severity, score, vector) from a CVSS vector, or from the effect when there is no attacker."""
        if vector.strip():
            try:
                normal = cvss.normalize(vector)
                score = cvss.base_score(normal)
            except cvss.VectorError as exc:
                raise Refusal(f"{exc} Example: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N") from None
            if score == 0:
                raise Refusal("That CVSS vector describes no impact (C, I and A are all N). Correct it or drop the finding.")
            return cvss.level(cwe, normal), score, normal
        if lens not in NO_VECTOR_NEEDED or cwe in ACCESS_CWES | FLOW_CWES or severity == "critical":
            raise Refusal("Pass `cvss` for this one, for example AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N. "
                          "Severity is calculated from it.")
        if severity not in SEVERITIES:
            raise Refusal(f"Pass `cvss`, or `severity` as one of {', '.join(SEVERITIES)} when there is no attacker.")
        return severity, SEVERITY_SCORE[severity], ""

    def _question(self, path: str, cwe: str, line: int, score: float, where: str) -> None:
        """Ask once about a score that is out of the ordinary for its weakness."""
        doubt = cvss.unusual(cwe, score)
        if doubt and (path, cwe, line) not in self._questioned:
            self._questioned.add((path, cwe, line))
            raise Refusal(f"{doubt} Send the usual vector, adapted to who can reach this code, or yours again if this case is "
                          f"different, and say in `{where}` what makes it so.")

    def _older(self, finding: Finding, leads: list[Finding]) -> None:
        """Ask once whether the change causes a defect that shows outside of it. Older ones do not fail a build."""
        key = (finding.file, finding.cwe, finding.line, "older")
        gate = stages.config_of(self.store).fail_on
        floor = min(sev_rank("medium"), sev_rank(gate if gate in SEVERITIES else "medium"))
        if key in self._questioned or sev_rank(finding.severity) < floor:
            return
        self._questioned.add(key)
        if leads:
            lead = leads[0]
            way = " → ".join(f"{s.file}:{s.line}" for s in lead.trace) or lead.location
            raise Refusal(f"{lead.id} is a lead of the scan for the same defect, reached through the change: {way}. If you mean "
                          f'that one, send this again with candidate="{lead.id}". If yours is reached in another way that was '
                          "there before the change, send it again as it is; it is then listed as an older defect.")
        spots = [f"{p}:{spans[0][0]}" for p, spans in self.store.get("changed").items() if p in self.known][:1]
        spots += [f"{p}:1" for p in sorted(self.store.get("deleted", []), key=lambda p: p not in self.store.get("taken"))[:1]]
        raise Refusal(f"The change does not touch {finding.location}, so this would be listed as an older defect that does not "
                      "count against the change. If the change causes it, for example because it takes a check away or opens a "
                      "new way in, send it again and put the changed line that does so, or the deleted file, in `trace`, "
                      f'such as "{" or ".join(spots) or "path:line"} - what changed here". If it was there before, send it again '
                      "as it is.")

    def report(
        self, title: str, lens: str, cwe: str, file: str, line: int, code: str, description: str, scenario: str,
        impact: str, fix: str, trace: list[str] | None = None, cvss_vector: str = "", severity: str = "",
        confidence: str = "medium", end_line: int = 0, candidate: str = "", besides: str = "", unit: str = "",
    ) -> str:
        """Check a claim against the code and record it."""
        mine = self._mine(unit)
        info = self._path(file)
        lens = lens.strip().lower()
        if lens not in skills.lenses():
            if mine is None or not mine.lenses:
                raise Refusal(f"Unknown lens {lens!r}. Use one of: {', '.join(skills.lenses())}.")
            lens = mine.lenses[0]
        match = re.search(r"(\d+)", cwe)
        if not match:
            raise Refusal("Pass the weakness as a CWE id such as CWE-89. The lens lists the common ones.")
        cwe = f"CWE-{int(match.group(1))}"
        for label, value, least in (("title", title, 8), ("description", description, 40), ("scenario", scenario, 30),
                                    ("impact", impact, 15), ("fix", fix, 15)):
            if len(value.strip()) < least:
                raise Refusal(f"`{label}` is too short to act on. Say concretely what happens in this code.")
        first, last = self._quote(info, line, end_line, code)
        if not overlap(self._seen().get(info.path, []), first, last):
            raise Refusal(f"You have not read {info.path}:{first}. Read it first: spectra_read([\"{info.path}\"]).")
        steps = self._steps(trace or [])
        if cwe in FLOW_CWES and len(steps) < 2:
            raise Refusal("This weakness is a path from input to effect. Pass `trace` with at least the place where the "
                          "input enters and the place where it does harm, each as `path:line - note`.")
        level, score, vector = self._rate(lens, cwe, cvss_vector, severity.strip().lower())
        if vector:
            self._question(info.path, cwe, first, score, "impact")
        finding = Finding(
            title=one_line(title, 140), severity=level, score=score, cvss=vector, file=info.path, line=first,
            end_line=last if last > first else 0, lens=lens, cwe=cwe, source="agent", agent=self.agent,
            confidence=confidence if confidence in CONFIDENCES else "medium", unit=mine.id if mine else "",
            code="\n".join(self._lines(info.path)[first - 1:min(last, first + 11)]), symbol=self._enclosing(info.path, first),
            description=secrets.redact(description.strip()), scenario=secrets.redact(scenario.strip()),
            impact=secrets.redact(impact.strip()), fix=secrets.redact(fix.strip()), trace=steps,
        )
        with self.store.transaction():
            return self._record(finding, candidate.strip(), re.findall(r"F\d+", besides.upper()), mine)

    @staticmethod
    def _settles(finding: Finding, lead: Finding) -> bool:
        """Whether a report is about this lead: the same lines, or a path that leads there."""
        def near(file: str, line: int, step: Step) -> bool:
            return step.file == file and abs(step.line - line) <= 2

        if lead.suppressed or judge.same_place(finding, lead):
            return judge.same_place(finding, lead)
        if judge.same_defect(finding, lead) or (finding.trace and near(lead.file, lead.line, finding.trace[-1])):
            return True
        return (
            any(near(lead.file, lead.line, step) for step in finding.trace)
            or any(near(finding.file, finding.line, step) for step in lead.trace))

    def _again(self, finding: Finding, other: Finding, lead: Finding | None, unit: Unit | None) -> str:
        """A defect that is recorded already. What the new report knows better is kept."""
        changes: dict = {}
        if other.status == "open" and not other.suppressed and judge.outranks(finding, other):
            changes = {name: getattr(finding, name) for name in (
                "title", "severity", "score", "cvss", "confidence", "description", "scenario", "impact", "fix", "trace", "code",
                "line", "end_line", "symbol", "cwe", "lens")}
        if other.earlier and not finding.earlier:
            changes.update(earlier=False, trace=finding.trace)
        elif finding.earlier and not other.earlier and changes:
            changes["trace"] = other.trace
        stays = finding.location if "line" in changes else other.location
        places = dict.fromkeys([*other.duplicates, other.location, finding.location])
        other = self.store.update_finding(other.id, duplicates=[p for p in places if p != stays], **changes)
        if lead:
            judge.fold(self.store, lead, other)
        if unit and other.unit != unit.id and other.id not in unit.also:
            self.store.update_unit(unit.id, also=[*unit.also, other.id])
        return (f"Already recorded as {other.id} ({one_line(other.title, 80)})"
                + (f", now rated {other.severity} as you say." if "severity" in changes else ".")
                + " Nothing more to do for this one.")

    def _record(self, finding: Finding, candidate: str, besides: list[str], unit: Unit | None) -> str:
        if candidate and self.store.finding(candidate) is None:
            raise Refusal(f"There is no candidate {candidate}. Leave `candidate` empty for a new finding.")
        live = [f for f in self.store.findings() if f.status != "refuted"]
        lead = next((f for f in live if f.id.lower() == candidate.lower() and f.source == "static"), None)
        if lead and not (self._settles(finding, lead) and (lead.suppressed or judge.same_weakness(finding.cwe, lead.cwe))):
            raise Refusal(f"{lead.id} is another defect: {one_line(lead.title, 100)} at {lead.location} ({lead.cwe}). Leave "
                          f"`candidate` empty for this one, and settle {lead.id} on its own."
                          + (f" If you mean that very defect, send this again with cwe={lead.cwe}."
                             if judge.same_place(finding, lead) else ""))
        beside = [f for f in live if f.source == "agent" and judge.same_place(f, finding)]
        # What the project accepts covers its own lines only: a new defect right below it is a new defect.
        same = [f for f in live if f is not lead and judge.same_defect(finding, f)
                and (not f.suppressed or judge.same_place(finding, f))]
        finding.earlier = stages.is_earlier(self.store, finding)
        if lead:  # the agent says that this is the defect which the scan has found the way to
            for name, value in judge.inherit(lead, finding).items():
                if name in ("earlier", "trace"):
                    setattr(finding, name, value)
        elif finding.earlier:
            # An old way to a place and one that the change opens are two things: the lead stays until somebody judges it.
            newer = [f for f in same if f.source == "static" and not f.suppressed and not f.earlier and not judge.is_fact(f)]
            same = [f for f in same if f not in newer]
            # The duplicate question below also explains how the other session reached these lines.
            if not any(f.suppressed for f in same) and not any(not f.earlier for f in beside):
                self._older(finding, newer)
        recorded = [f for f in same if f.source == "agent" and f.earlier == finding.earlier]
        if other := next((f for f in recorded if lead is None or judge.folds(lead, f)), None):
            return self._again(finding, other, lead, unit)
        same = [f for f in same if f.source == "static"]
        # Of what the scan found, an open lead at the very same lines fits best.
        same.sort(key=lambda f: (bool(f.suppressed), not judge.same_place(finding, f)))
        for other in [lead] if lead else same:
            if not judge.is_fact(other):
                lead = other
                break
            if judge.same_place(finding, other):
                if not judge.outranks(finding, other):
                    return f"Already in the report as {other.id} ({one_line(other.title, 80)}). Nothing more to do for this one."
                lead = other
                break
            lead = None  # two neighbours, such as a token and a default password, are two defects
        if new := [f for f in beside if f.id not in besides]:
            other = new[0]
            key = (finding.file, finding.cwe, finding.line, "beside", other.id, lead.id if lead else "")
            if not besides and key in self._questioned:
                return self._again(finding, other, lead, unit)
            self._questioned.add(key)
            context = ""
            if finding.earlier and not other.earlier:
                way = " → ".join(f"{s.file}:{s.line}" for s in other.trace) or other.location
                context = f"It is reached through the change: {way}. Yours would count as an older defect. "
            settle = f", which settles {lead.id}" if lead else ""
            raise Refusal(f"{other.id} is already recorded for these lines: {one_line(other.title, 100)} ({other.cwe}). "
                          f"{context}If one change fixes both, send this again as it is{settle}. "
                          + f'If yours would remain, send it again with besides="{", ".join(f.id for f in beside)}" and say in '
                          "the description what remains.")
        if lead is not None:
            finding.rule, finding.fingerprint = lead.rule, lead.fingerprint  # keeps the baseline valid
        if not finding.fingerprint:
            nth = sum(1 for f in live if (f.file, f.cwe, f.symbol, f.line) == (finding.file, finding.cwe, finding.symbol,
                                                                              finding.line))
            finding.fingerprint = fingerprint(finding.file, finding.cwe, finding.code, finding.symbol, nth)
        stages.place_with(self.store, finding, self._lines(finding.file), lead)
        if lead is not None:
            self.store.update_finding(lead.id, state="merged")
        self.store.add_finding(finding)
        self._log(unit, "finding", f"{finding.id} [{finding.severity}] {finding.title}")
        said = f"Recorded {finding.id}: {finding.severity}" + (f" {finding.score}" if finding.cvss else "")
        return f"{said} at {finding.location}." + (
            " The scan had rated it higher, so a second reviewer will look at it." if plan.played_down(finding) else "")

    def dismiss(self, candidate: str, reason: str) -> str:
        """Close a static candidate that is not a real defect."""
        finding = self.store.finding(candidate.strip())
        if finding is None or finding.source != "static":
            raise Refusal(f"There is no static candidate {candidate}. Candidates are listed in your assignment.")
        unit = next((u for u in self._held() if finding.id in u.candidates), None)
        if unit is None:
            raise Refusal(f"{finding.id} is not one of your candidates. It is in the report and stays there; leave it.")
        if len(reason.strip()) < 25:
            raise Refusal("Say what makes it harmless: the guard, the constant or the type, with its file and line.")
        self.store.update_finding(finding.id, status="refuted", verdict=one_line(secrets.redact(reason), 600),
                                  verified_by=self.agent or "agent")
        self._log(unit, "dismiss", f"{finding.id} {finding.title}")
        return f"Dismissed {finding.id}."

    def verdict(
        self, finding: str, verdict: str, reason: str, evidence: list[str], cvss_vector: str = "", severity: str = "",
        same_as: str = "",
    ) -> str:
        """Record the second opinion on a finding."""
        target = self.store.finding(finding.strip())
        if target is None:
            raise Refusal(f"There is no finding {finding}.")
        unit = next((u for u in self._held() if target.id in u.findings), None)
        if unit is None:
            raise Refusal(f"{target.id} is not in your assignment.")
        if verdict not in ("confirmed", "refuted", "uncertain"):
            raise Refusal("`verdict` must be confirmed, refuted or uncertain.")
        if len(reason.strip()) < 40:
            raise Refusal("Explain the verdict: what you followed, and the line that decides it.")
        steps = self._steps(evidence)
        current = [s for s in steps if s.file not in self.outside]
        if not current:
            raise Refusal("Pass `evidence` with at least one `path:line - what it shows` in a file you have read.")
        seen = self._seen()
        unread = [f"{s.file}:{s.line}" for s in current if not overlap(seen.get(s.file, []), s.line, s.line)]
        if unread:
            raise Refusal(f"You have not read {', '.join(unread)} in this session. Read the evidence before you judge.")
        changes: dict = {
            "status": verdict, "verified_by": self.agent or "agent",
            "verdict": one_line(secrets.redact(reason), 900) + " Evidence: "
            + "; ".join(f"{s.file}:{s.line}" + (f" ({s.note})" if s.note else "") for s in steps),
        }
        severity = severity.strip().lower()
        if verdict != "refuted" and (cvss_vector.strip() or severity not in ("", target.severity)):
            if target.cvss and not cvss_vector.strip():
                raise Refusal(f"{target.id} is rated by its vector {target.cvss}. Correct that in `cvss`; severity follows.")
            level, score, vector = self._rate(target.lens, target.cwe, cvss_vector, severity)
            if vector:
                self._question(target.file, target.cwe, target.line, score, "reason")
            changes.update(severity=level, score=score, cvss=vector)
        if verdict == "confirmed":
            changes["confidence"] = "high"
        with self.store.transaction():
            twin = self._twin(target, verdict, same_as.strip())
            before = judge.confirmed_as(self.store, target)
            level = changes.get("severity", target.severity)
            if before and (verdict != "confirmed" or sev_rank(level) < sev_rank(before.severity)):
                raise Refusal(f"{before.id} was confirmed as {before.severity} and folded into {target.id}, because both "
                              f"describe one defect. Confirm {target.id} with at least that rating.")
            updated = self.store.update_finding(target.id, **changes)
            if twin:
                judge.fold(self.store, updated, twin)
        self._log(unit, "folded" if twin else verdict, f"{target.id} {f'into {twin.id}' if twin else target.title}")
        left = [i for i in unit.findings if (f := self.store.finding(i)) and f.status == "open"]
        said = f"{target.id} is folded into {twin.id}." if twin else f"{target.id} is {verdict} ({updated.severity})."
        return said + (f" Still open: {', '.join(left)}." if left else " Every finding has a verdict; call spectra_done.")

    def _twin(self, target: Finding, verdict: str, same_as: str) -> Finding | None:
        """The finding that ``target`` repeats, if the reviewer says so and it makes sense."""
        if not same_as:
            return None
        twin = next((f for f in self.store.findings() if f.id.lower() == same_as.lower()), None)
        if twin is None or twin.id == target.id:
            raise Refusal(f"There is no other finding {same_as} to fold {target.id} into. Leave `same_as` empty.")
        if verdict != "confirmed" or not twin.counts:
            raise Refusal("`same_as` is for a real defect that is recorded twice. Leave it empty here.")
        return twin

    def summary(self, overview: str, priorities: list[str], chains: list[str], strengths: list[str]) -> str:
        """Store the text that opens the report."""
        if len(overview.split()) < 25:
            raise Refusal("`overview` needs 3 to 6 full sentences.")
        ids = {f.id for f in self.store.findings()} | {"S3"}  # also a place where files are kept
        for text in [*priorities, *chains]:
            unknown = [i for i in re.findall(r"\b[FS]\d+\b", text) if i not in ids]
            if unknown:
                raise Refusal(f"{', '.join(unknown)} is not a finding of this run.")
        for chain in chains:
            if len(set(re.findall(r"\b[FS]\d+\b", chain))) < 2:
                raise Refusal("A chain needs at least two finding ids. Put single findings under priorities.")
        self.store.set("summary", {
            "overview": secrets.redact(overview.strip()), "priorities": [one_line(p, 400) for p in priorities[:7]],
            "chains": [one_line(c, 600) for c in chains[:3]], "strengths": [one_line(s, 240) for s in strengths[:4]],
            "by": self.agent,
        })
        return "Saved. Call spectra_done."

    def findings(self, severity: str = "", status: str = "", finding: str = "", page: int = 1) -> str:
        """The run's findings as a list, or one in full."""
        if finding:
            found = self.store.finding(finding.strip())
            if found is None:
                raise Refusal(f"There is no finding {finding}.")
            return self._detail(found)
        rows = [f for f in order(self.store.findings()) if not f.suppressed]
        rows = [f for f in rows if (f.status == status if status else f.status != "refuted")]
        if severity:
            rows = [f for f in rows if sev_rank(f.severity) >= sev_rank(severity)]
        if not rows:
            return "No findings match."
        size = 40
        pages = (len(rows) - 1) // size + 1
        page = max(1, min(page, pages))
        out = [f"{plural(len(rows), 'finding')}" + (f", page {page} of {pages}" if pages > 1 else "")]
        for item in rows[(page - 1) * size:page * size]:
            out.append(f"{item.id} [{item.severity}, {self._standing(item)}] {item.title}\n  {item.location} · {item.lens} · "
                       f"{item.cwe}")
            if item.source == "agent" and item.impact:
                out.append(f"  impact: {one_line(item.impact, 200)}")
        return "\n".join(out)

    # -- finishing --------------------------------------------------------

    def _unread(self, unit: Unit) -> tuple[list[str], int]:
        """Ranges of the assignment that were never opened, and how much that is."""
        mine = self.store.coverage(unit.id)
        missing, amount = [], 0
        for place, (served, length) in self.store.get(f"cut:{unit.id}", {}).items():
            path, _, line = place.rpartition(":")
            mine[path] = merge_ranges([*mine.get(path, []), (int(line), int(line))])
            if served < MUST_SEE and any(t.path == path and t.start <= int(line) <= (t.end or 10**9) for t in unit.targets):
                missing.append(f"{place}@{served}")
                amount += min(length, MUST_SEE) - served
        for target in unit.targets:
            info = self.known[target.path]
            last = min(target.end or info.lines, info.lines)
            length = last - target.start + 1
            ranges = mine.get(target.path, [])
            if length <= 0 or overlap(ranges, target.start, last) >= length * 0.95:
                continue
            at = target.start
            for start, end in merge_ranges([*ranges, (last + 1, last + 1)]):
                if start > at and at <= last:
                    missing.append(f"{target.path}:{at}-{min(start - 1, last)}")
                    amount += min(start - 1, last) - at + 1
                at = max(at, end + 1)
        return missing, amount

    def _account(self, unit: Unit, answers: list[str]) -> list[str]:
        """Keep what the agent says about its entry points. Returns the ones it has not mentioned."""
        if "access" not in unit.lenses:
            return []  # another session has that task, and looks at them with that question in mind
        said = dict(unit.answers)
        open_ = {(e.file, e.line) for e in unit.entries} - {tuple(self._split(k)[:2]) for k in said}
        given = []
        for raw in answers[:200]:
            match = _PLACE.match(raw)
            text = one_line(secrets.redact(match.group(3)), 300) if match else ""
            if len(text) < 12 and not re.search(r"\b[FS]\d+\b", text):
                continue
            try:
                given.append((self._path(match.group(1).strip()).path, int(match.group(2)), text))
            except Refusal:
                continue
        # Exact places first, so that a line number that is a little off cannot take its neighbour's answer.
        for path, line, text in sorted(given, key=lambda g: (g[0], g[1]) not in open_):
            near = min((e for e in open_ if e[0] == path and abs(e[1] - line) <= 3), key=lambda e: abs(e[1] - line), default=None)
            place = near or (path, line)
            open_.discard(place)
            said[f"{place[0]}:{place[1]}"] = text
        if said != unit.answers:
            self.store.update_unit(unit.id, answers=said)
        return [f"{path}:{line}" for path, line in sorted(open_)]

    def _insist(self, unit: Unit, open_: int) -> bool:
        """Whether to send the session back once more: twice, and again whenever it got something done since the last time."""
        with self.store.transaction():
            times, before = self.store.get(f"refused:{unit.id}", [0, open_])
            times = 1 if open_ < before else times + 1
            self.store.set(f"refused:{unit.id}", [times, open_])
        return times <= 2

    def done(self, unit: str = "", notes: str = "", entry_points: list[str] | None = None) -> str:
        """Close the assignment, if the work it asked for was done."""
        current = self._mine(unit)
        if current is None:
            raise Refusal("You hold no open assignment. Call spectra_next.")
        if current.status == "done":
            return "This assignment is already complete. Reply DONE and stop."
        problems: list[str] = []
        missing, left, silent, amount = [], [], [], 0
        if current.kind == "hunt":
            missing, amount = self._unread(current)
            if missing:
                problems.append("Not read yet: spectra_read([" + ", ".join(f'"{m}"' for m in missing[:NAMED]) + "])"
                                + (f" and {len(missing) - NAMED} more" if len(missing) > NAMED else ""))
            left = [i for i in current.candidates if (f := self.store.finding(i)) and f.status == "open"
                    and i in {c.id for c in self.store.findings(source="static")}]
            if left:
                problems.append(f"Candidates without a decision: {', '.join(left)}. Report or dismiss each.")
            if silent := self._account(current, entry_points or []):
                problems.append(f"Entry points you have not accounted for in `entry_points`: {', '.join(silent[:30])}"
                                + (f" and {len(silent) - 30} more." if len(silent) > 30 else "."))
        elif current.kind == "verify":
            left = [i for i in current.findings if (f := self.store.finding(i)) and f.status == "open"]
            if left:
                problems.append(f"Findings without a verdict: {', '.join(left)}.")
        elif not self.store.get("summary"):
            problems.append("The summary is missing. Call spectra_summary first.")
        if problems and self._insist(current, amount + len(left) + len(silent)):
            raise Refusal("Not finished.\n" + "\n".join(problems))
        note = one_line(secrets.redact(notes), 600)
        if problems:
            note = one_line(f"Closed early. {' '.join(problems)} {note}", 900)
        early = bool(missing or silent or (left and current.kind == "verify"))
        self.store.update_unit(current.id, status="done", finished=time.time(), note=note, early=early)
        self._log(current, "done", current.title)
        if self.unit_id:
            return f"{current.id} is complete. Reply DONE and stop."
        rest = [u for u in self.store.units() if u.status == "pending"]
        return f"{current.id} is complete, {plural(len(rest), 'unit')} left in this stage. Call spectra_next."

    def _closing(self) -> str:
        from spectra_audit.report import load, pdf, write

        files = write(self.root, self.store)
        shared, _ = pdf.beside(load(self.store, self.store.path.parent.name), files["html"].parent)
        if shared:
            files = {"pdf": shared, **files}
        found = [f for f in stages.final_findings(self.store) if f.counts]
        totals = ", ".join(f"{n} {name}" for name, n in judge.counts(found).items() if n) or "no findings"
        rows = [f"- {f.id} [{f.severity}, {f.status}] {f.title} ({f.location})" for f in found[:15]]
        return "\n".join([
            f"The audit is complete: {totals}.", *rows,
            *([f"and {len(found) - 15} more in the report"] if len(found) > 15 else []),
            "Reports: " + ", ".join(str(p) for p in files.values()),
            "Tell the user the most important findings in your own words and name the report files, the PDF first, since it "
            "can be sent to a team. Offer to fix the confirmed ones, starting with the most severe.",
        ])

    def status(self) -> str:
        """Progress of the run."""
        units = self.store.units()
        done = [u for u in units if u.status in ("done", "cached")]
        found = judge.counts(self.store.findings())
        seen = sum(e - s + 1 for ranges in self.store.coverage().values() for s, e in ranges)
        return (f"Stage: {self.store.get('stage')}. Units: {len(done)} of {len(units)} complete. "
                f"Lines read by agents: {seen:,}. Findings so far: "
                + (", ".join(f"{n} {name}" for name, n in found.items() if n) or "none") + ".")

