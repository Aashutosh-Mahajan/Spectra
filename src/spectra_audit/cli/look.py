"""How Spectra looks in a terminal: colours, glyphs and the few shapes every screen is made of.

Text that comes from a project or an agent always goes through :func:`safe`,
so a file name cannot repaint the terminal, and is never read as markup.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass

from rich.console import Console, RenderableType
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from spectra_audit import __version__
from spectra_audit.core.text import one_line

WIDTH = 104
SEVERITY = {"critical": "bold #e5484d", "high": "#f2711c", "medium": "#d19a1a", "low": "#3e9bdc", "info": "#8a8f98"}
GOOD, BAD, WARN = "#30a46c", "#e5484d", "#d19a1a"
# One hue per lens, in the order of the lenses.
HUES = ("#ff5c6c", "#ff8a4c", "#ffc24b", "#d7dd4a", "#7ddc6f", "#3fd6a0", "#35c9d6", "#4aa8ff", "#6f86ff", "#9a78ff", "#c86bff",
        "#ff6bd0")


@dataclass(frozen=True)
class Glyphs:
    beam: str = "──"
    prism: str = "▲"
    full: str = "━"
    half: str = "╸"
    rest: str = "─"
    point: str = "❯"
    on: str = "◉"
    off: str = "○"
    done: str = "●"
    busy: str = "◐"
    todo: str = "○"
    fail: str = "✕"
    ok: str = "✓"
    bad: str = "✕"
    dot: str = "·"
    edge: str = "▌"
    spin: str = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


ASCII = Glyphs("--", "^", "=", "-", ".", ">", "[x]", "[ ]", "#", "~", ".", "x", "ok", "x", "-", "|", "|/-\\")


def safe(text: object, limit: int = 0) -> str:
    """Untrusted text on one line, without control characters."""
    return one_line(str(text), limit)


def minutes(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 3600:
        return f"{seconds // 60}:{seconds % 60:02}"
    return f"{seconds // 3600}:{seconds % 3600 // 60:02}:{seconds % 60:02}"


def spoken(seconds: float) -> str:
    """A duration for a sentence."""
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min" + (f" {seconds % 60} s" if seconds % 60 else "")
    return f"{seconds // 3600} h {seconds % 3600 // 60} min"


def short(number: float) -> str:
    """12.3k, 4.1M."""
    for size, unit in ((1e9, "B"), (1e6, "M"), (1e3, "k")):
        if number >= size:
            return f"{number / size:.{0 if number >= 100 * size else 1}f}{unit}"
    return f"{number:.0f}"


class _Output(Console):
    def on_broken_pipe(self) -> None:
        # Let the CLI handle this. Rich and Click otherwise turn a closed pipe into exit 1 (a failed audit).
        self.quiet = True
        raise BrokenPipeError from None


class Look:
    """The console and what it can show."""

    def __init__(self, console: Console | None = None) -> None:
        self.console = console or _Output(highlight=False)
        self.err = Console(stderr=True, highlight=False)
        self.g = Glyphs() if self._draws() else ASCII
        self.blank = True  # whether the last line is empty
        self.live = self.console.is_terminal and not self.console.is_dumb_terminal and not os.environ.get("CI")

    def aside(self) -> Look:
        """The same on standard error, for when standard output carries a report."""
        return Look(self.err)

    def _draws(self) -> bool:
        """Whether the glyphs arrive. PowerShell reads what is piped to it in an old code page, so it gets plain ones."""
        if sys.platform == "win32" and not self.console.is_terminal and not os.environ.get("CI"):
            return False
        try:
            "".join(vars(Glyphs()).values()).encode(self.console.encoding)
        except (UnicodeEncodeError, LookupError):
            return False
        return True

    @property
    def width(self) -> int:
        return min(self.console.width - 2, WIDTH)

    # -- shapes -----------------------------------------------------------

    def mark(self, lit: Iterable[int] | None = None) -> Text:
        """A beam that enters a prism and leaves it as the twelve lenses. ``lit`` are the ones in use."""
        chosen = set(range(len(HUES)) if lit is None else lit)
        text = Text.assemble((self.g.beam, "dim"), (self.g.prism, "bold"))
        for index, hue in enumerate(HUES):
            text.append(self.g.full if index in chosen else self.g.rest, style=hue if index in chosen else "dim")
        return text

    def title(self, *facts: str, right: str = "", lit: Iterable[int] | None = None) -> RenderableType:
        """The first line of a screen."""
        left = self.mark(lit).append("  spectra", style="bold")
        for fact in facts:
            left.append(f"  {self.g.dot}  ", style="dim").append(safe(fact))
        row = Table.grid(expand=True, padding=0)
        row.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        row.add_column(justify="right", no_wrap=True)
        row.add_row(left, Text(right, style="dim"))
        return row

    def bar(self, share: float, width: int, hue: str) -> Text:
        """Progress as a line. A started line shows at least a sliver, and only a finished one is full."""
        share = min(max(share, 0.0), 1.0)
        steps = int(share * width * 2)
        if 0 < share < 1:
            steps = min(max(steps, 1), width * 2 - 1)
        full, half = divmod(steps, 2)
        done, rest = self.g.full * full + (self.g.half if half else ""), self.g.rest * (width - full - half)
        return Text.assemble((done, hue), (rest, "dim"))

    def severity(self, name: str, width: int = 8) -> Text:
        return Text(name.ljust(width), style=SEVERITY.get(name, ""))

    def totals(self, counts: dict[str, int]) -> Text:
        """``1 critical  2 high``, each in its colour."""
        parts = [Text(f"{n} {name}", style=SEVERITY[name]) for name, n in counts.items() if n]
        return Text("  ").join(parts) if parts else Text("none", style="dim")

    def facts(self, rows: Iterable[tuple[str, RenderableType | str]], label: int = 11) -> Table:
        """Labelled lines, as at the end of an audit."""
        table = Table.grid(padding=0)
        table.add_column(width=label, no_wrap=True, style="dim")
        table.add_column(ratio=1, overflow="fold")
        for name, value in rows:
            table.add_row(name, Text(value) if isinstance(value, str) else value)
        return table

    # -- printing ---------------------------------------------------------

    def put(self, *items: RenderableType | str, style: str = "") -> None:
        """Print within the margins."""
        self.blank = False
        for item in items:
            body = Padding(Text(item, style=style) if isinstance(item, str) else item, (0, 0, 0, 2))
            if self.console.is_terminal:
                self.console.print(body, width=self.width + 2)
                continue
            with self.console.capture() as taken:  # a file or a pipe needs no padding on the right
                self.console.print(body, width=self.width + 2)
            for line in taken.get().splitlines():
                self.console.print(Text(line.rstrip()), soft_wrap=True)

    def copy(self, text: str) -> None:
        """Text that is meant to be copied into a file: no margin, and no line is broken."""
        self.blank = False
        self.console.print(Text(text.rstrip()), soft_wrap=True)

    def gap(self) -> None:
        self.blank = True
        self.console.print()

    def head(self, *facts: str) -> None:
        self.gap()
        self.put(self.title(*facts))
        self.gap()

    def tell(self, good: bool, text: str, detail: Text | str = "") -> None:
        """How something went, with a detail behind it."""
        line = Text.assemble((f"{self.g.ok if good else self.g.bad} ", GOOD if good else BAD), safe(text))
        if detail:
            line.append("  ").append_text(detail) if isinstance(detail, Text) else line.append(f"  {safe(detail)}", style="dim")
        self.put(line)

    def busy(self, text: str) -> AbstractContextManager:
        """A sign that something is being waited for."""
        if not self.live:
            return nullcontext()
        return self.console.status(Text(text, style="dim"), spinner="dots", spinner_style="dim")

    def note(self, text: str, style: str = WARN) -> None:
        """Something the person should know, on standard error so that piped output stays clean."""
        self.blank = False
        if self.err.is_terminal:
            self.err.print(Padding(Text(safe(text), style=style), (0, 0, 0, 2)), width=min(self.err.width, WIDTH + 2))
        else:
            self.err.print(Text(safe(text)), soft_wrap=True)

    def version(self) -> str:
        return f"spectra {__version__}"
