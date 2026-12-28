"""Watching an audit. Everything shown is read from the run record, so bars move only when code was opened."""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager

from rich.console import Group, RenderableType
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from spectra_audit.audit import judge
from spectra_audit.audit.run import Audit, Halt
from spectra_audit.cli import logo
from spectra_audit.cli.look import BAD, Look, minutes, safe
from spectra_audit.cli.steady import Steady
from spectra_audit.core.models import Unit, order
from spectra_audit.report.model import lens_coverage

_STEPS = {"files": "Reading the project", "code": "Following data and checking patterns",
          "dependencies": "Looking up known vulnerabilities",
          "history": "Searching the git history", "plan": "Planning the sessions"}
_DOING = {"open": "starting {}", "start": "reading the assignment", "read": "reading {}", "search": "searching for {}",
          "trace": "tracing {}", "finding": "reported {}", "dismiss": "dismissed {}", "confirmed": "confirmed {}",
          "refuted": "refuted {}", "folded": "folded {}", "uncertain": "could not settle {}", "retry": "starting again",
          "wait": "{}"}
_STAGES = (("hunt", "Hunt"), ("verify", "Second opinions"), ("synthesize", "Summary"))


@contextmanager
def scanning(look: Look):
    """A line that says what the scan is doing. Yields the callback the scan reports to."""
    if not look.live:
        yield None
        return
    began, state = time.monotonic(), ["files", 0, 1]

    def draw() -> RenderableType:
        name, done, total = state
        row = Text(look.g.spin[int((time.monotonic() - began) * 10) % len(look.g.spin)] + "  ", style="medium")
        row = Text().append_text(row)
        row.append(_STEPS.get(name, name))
        if total > 1:
            row.append("  ").append_text(look.bar(done / total, 24)).append(f"  {done:,} of {total:,}", style="dim")
        return look.staged(Padding(row, (0, 0, 0, 2)))

    with Steady(get_renderable=draw, console=look.console, transient=True, refresh_per_second=10):
        def tell(name: str, done: int, total: int) -> None:
            state[:] = [name, done, total]
        yield tell


class Board:
    """The live view of one audit."""

    def __init__(self, look: Look, audit: Audit, name: str, about: str) -> None:
        self.look, self.audit, self.store = look, audit, audit.store
        self.name, self.about = name, about
        self.began = time.monotonic()
        self.files = self.store.files()
        self.heard = 0
        self.fault: BaseException | None = None

    def follow(self) -> Halt | None:
        """Run the audit and show it until it ends. Ctrl+C ends it early and keeps what is there."""
        if self.audit.jobs < self.audit.requested_jobs:
            self.look.note(f"Available memory limits this audit to {self.audit.jobs} concurrent "
                           f"{'session' if self.audit.jobs == 1 else 'sessions'} (requested {self.audit.requested_jobs}).")

        def work() -> None:
            try:
                self.audit.conduct()
            except BaseException as exc:  # handed to the thread that can report it
                self.fault = exc

        thread = threading.Thread(target=work, name="audit", daemon=True)
        thread.start()
        if self.look.live:
            with Steady(self.draw(), console=self.look.console, transient=True, auto_refresh=False,
                      vertical_overflow="crop") as live:
                while thread.is_alive():
                    self._wait(thread, 0.2)
                    live.update(self.draw(), refresh=True)
        else:
            while thread.is_alive():
                self._wait(thread, 0.5)
                self._lines()
            self._lines()
        if self.fault:
            raise self.fault
        return self.audit.halt

    def _wait(self, thread: threading.Thread, seconds: float) -> None:
        try:
            thread.join(seconds)
        except KeyboardInterrupt:
            if self.audit.stop.is_set():
                raise
            self.audit.stop.set()

    # -- without a terminal -----------------------------------------------

    def _lines(self) -> None:
        """What happened since the last call, one line each."""
        titles = None
        for number, _, unit, kind, text in self.store.events(self.heard):
            self.heard = number
            if kind not in ("start", "finding", "done", "failed", "cached", "retry", "wait"):
                continue
            titles = titles or {u.id: u.title for u in self.store.units()}
            line = {"start": f"{unit} started: {titles.get(unit, '')}", "finding": text, "done": f"{unit} done",
                    "failed": f"{unit} failed: {text}", "cached": f"{unit} unchanged since an earlier audit: {text}",
                    "retry": f"{unit} starts again: {text}", "wait": f"{unit}: {text}"}[kind]
            self.look.console.print(Text(f"  {minutes(time.monotonic() - self.began):>6}  {safe(line, 200)}"), soft_wrap=True)

    # -- on a terminal ----------------------------------------------------

    def draw(self) -> RenderableType:
        look, units = self.look, self.store.units()
        coverage = lens_coverage(units, self.files, self.store.coverage_by_unit())
        found = order([f for f in self.store.findings() if f.counts])
        running = [u for u in units if u.status == "running"]
        height = max(look.console.height - 1, 12)
        # Fixed rows: margins, title, stages, sessions, totals, key hint.
        fixed = 11 + max(len(running), 1)
        lenses = self._lenses(coverage, found, height - fixed - 3)
        extra = logo.SMALL[1] - 1
        knot = bool(look.room()) and height - fixed - max(lenses.row_count, 1) >= extra
        spare = height - fixed - lenses.row_count - 1 - (extra if knot else 0)
        spent = minutes(time.monotonic() - self.began)
        top = logo.hero([("project", safe(self.name)), ("agent", safe(self.about)), ("time", spent)], logo.SMALL, look.light) \
            if knot else look.title(self.name, self.about, right=spent)
        parts: list[RenderableType] = [Text(), top, Text(), lenses, Text(), self._stages(units), Text(), self._sessions(running)]
        if found and spare > 0:
            parts += [Text(), self._findings(found[:min(spare, 8)])]
        total = sum(c.planned for c in coverage)
        read = sum(c.read for c in coverage)
        foot = Text.assemble(("Findings  ", "dim"), look.totals(judge.counts(found)))
        if total:
            foot.append(f"   {read / total:.0%} of the plan read", style="dim")
        parts += [Text(), foot, Text("Stopping. What is done stays done." if self.audit.stop.is_set() else
                                     "Ctrl+C stops and writes the report so far.", style="dim")]
        body = Group(*parts) if look.width < 40 else _Narrow(Group(*parts), look.width)
        return look.page(Padding(body, (0, 0, 0, 2), expand=look.width >= 40))

    def _lenses(self, coverage: list, found: list, room: int) -> Table:
        """One line per lens; two lenses share a line when the window is low."""
        look = self.look
        across = 2 if len(coverage) > max(room, 4) and look.width >= 90 else 1
        width = max(8, (look.width // across) - 24 - 20)
        table = Table.grid(padding=(0, 2, 0, 0))
        cells = []
        for item in coverage:
            count = sum(f.lens == item.id for f in found)
            cells.append([Text(item.name), look.bar(item.share, min(width, 48)),
                          Text(f"{item.share:4.0%}", style="" if item.read else "dim"),
                          Text(f"{count} found" if count else "")])
        rows = (len(cells) + across - 1) // across
        for index in range(rows):
            row = [cell for unit in cells[index::rows][:across] for cell in unit]
            table.add_row(*row)
        return table

    def _stages(self, units: list[Unit]) -> Table:
        look = self.look
        signs = {"done": (look.g.done, ""), "cached": (look.g.done, "dim"), "running": (look.g.busy, "bold"),
                 "failed": (look.g.fail, BAD), "pending": (look.g.todo, "dim")}
        table = Table.grid(padding=(0, 2, 0, 0))
        for kind, name in _STAGES:
            mine = [u for u in units if u.kind == kind]
            dots = Text()
            for unit in mine:
                sign, style = signs.get(unit.status, (look.g.todo, "dim"))
                dots.append(sign, style=style)
            finished = sum(u.status in ("done", "cached") for u in mine)
            table.add_row(Text(name, style="" if mine else "dim"), dots,
                          Text(f"{finished} of {len(mine)}" if mine else "later", style="dim"))
        return table

    def _sessions(self, running: list[Unit]) -> Table:
        look, now = self.look, time.time()
        last = self.store.last_events()
        spin = look.g.spin[int(time.monotonic() * 8) % len(look.g.spin)]
        table = Table.grid(padding=(0, 2, 0, 0), expand=True)
        table.add_column(no_wrap=True)
        table.add_column(ratio=2, no_wrap=True, overflow="ellipsis")
        table.add_column(ratio=3, no_wrap=True, overflow="ellipsis")
        table.add_column(justify="right", no_wrap=True)
        for unit in running:
            _, kind, text = last.get(unit.id, (0, "open", ""))
            table.add_row(Text(f"{spin} {unit.id}"), Text(safe(unit.title)),
                          Text(safe(_DOING.get(kind, "{}").format(text), 120), style="dim"),
                          Text(minutes(now - unit.started), style="dim"))
        if not running:
            table.add_row(Text(spin), Text("Preparing the next sessions", style="dim"), "", "")
        return table

    def _findings(self, found: list) -> Table:
        table = Table.grid(padding=(0, 2, 0, 0), expand=True)
        table.add_column(no_wrap=True)
        table.add_column(no_wrap=True, style="dim")
        table.add_column(ratio=3, no_wrap=True, overflow="ellipsis")
        table.add_column(ratio=2, no_wrap=True, overflow="ellipsis", style="dim")
        for finding in found:
            table.add_row(self.look.severity(finding.severity), finding.id, Text(safe(finding.title)),
                          Text(safe(finding.location)))
        return table


class _Narrow:
    """Keeps lines readable on wide windows."""

    def __init__(self, body: RenderableType, width: int) -> None:
        self.body, self.width = body, width

    def __rich_console__(self, console, options):
        yield from console.render(self.body, options.update(width=min(self.width, options.max_width)))
