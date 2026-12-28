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

from rich.console import Console, Group, RenderableType
from rich.padding import Padding
from rich.styled import Styled
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from spectra_audit import __version__
from spectra_audit.brand import NIGHT, ORCHID, PETAL, PLUM, ROSE, WINE
from spectra_audit.cli import logo
from spectra_audit.core.text import one_line

WIDTH = 104
# Names of styles, which a theme below fills in. The colours are few, so a sign and a word always say the same.
SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}
GOOD, BAD, WARN = "good", "bad", "warn"
_DARK = {"ink": PETAL, "dim": ORCHID, "line": PLUM, "critical": f"bold {NIGHT} on {PETAL}", "high": f"bold {PETAL}",
         "medium": ROSE, "low": ORCHID, "info": ORCHID, "good": f"bold {PETAL}", "bad": f"bold {NIGHT} on {ROSE}", "warn": ROSE}
_LIGHT = {"ink": NIGHT, "dim": WINE, "line": PETAL, "critical": f"bold {PETAL} on {NIGHT}", "high": f"bold {PLUM}",
          "medium": WINE, "low": ORCHID, "info": ORCHID, "good": f"bold {PLUM}", "bad": f"bold {PETAL} on {PLUM}", "warn": WINE}


@dataclass(frozen=True)
class Glyphs:
    mark: str = "∞"
    critical: str = "■"
    high: str = "▲"
    medium: str = "◆"
    low: str = "●"
    info: str = "○"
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


ASCII = Glyphs("oo", "!", "^", "*", "o", ".", "=", "-", ".", ">", "[x]", "[ ]", "#", "~", ".", "x", "ok", "x", "-", "|", "|/-\\")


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


def light() -> bool:
    """Whether the terminal has a light background. ``SPECTRA_THEME`` decides, else what the terminal says of itself."""
    if chosen := os.environ.get("SPECTRA_THEME", "").lower():
        return chosen == "light"
    return os.environ.get("COLORFGBG", "").rpartition(";")[2] in ("7", "15")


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
        self.light = light()
        for console in (self.console, self.err):
            console.push_theme(Theme(_LIGHT if self.light else _DARK))
            console.style = "ink"
        self.g = Glyphs() if self._draws() else ASCII
        self.stage: list[tuple[str, str]] | None = None  # what the start screen says while questions are asked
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

    def page(self, body: RenderableType) -> RenderableType:
        """What a live view shows. Rich gives those no base colour of their own."""
        return Styled(body, "ink")

    def room(self, below: int = 0) -> tuple[int, int] | None:
        """The size of the knot that leaves ``below`` lines free, or None where it does not fit or cannot be drawn."""
        if self.g is ASCII or self.console.legacy_windows or not self.console.is_terminal:
            return None
        free = self.console.height - below - 2
        for size in (logo.BIG, logo.SMALL):
            if free >= size[1] and self.console.width >= size[0] + 48:
                return size
        return None

    def hero(self, facts: Iterable[tuple[str, str]] = (), below: int = 0) -> RenderableType | None:
        """The knot with the name and some facts beside it, if there is room."""
        size = self.room(below)
        if size is None:
            return None
        rows = [(label, safe(value)) for label, value in facts]
        return logo.hero(rows, size, self.light)

    def banner(self, *facts: tuple[str, str], below: int = 0) -> bool:
        """Print the knot with the name and some facts, if there is room."""
        top = self.hero(facts, below)
        if top is None:
            return False
        self.gap()
        self.put(top)
        self.gap()
        return True

    def title(self, *facts: str, right: str = "") -> RenderableType:
        """The first line of a screen."""
        left = Text.assemble((self.g.mark, "medium"), ("  spectra", "bold"))
        for fact in facts:
            left.append(f"  {self.g.dot}  ", style="dim").append(safe(fact))
        row = Table.grid(expand=True, padding=0)
        row.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        row.add_column(justify="right", no_wrap=True)
        row.add_row(left, Text(right, style="dim"))
        return row

    def bar(self, share: float, width: int) -> Text:
        """Progress as a line that brightens. A started line shows at least a sliver, and only a finished one is full."""
        share = min(max(share, 0.0), 1.0)
        steps = int(share * width * 2)
        if 0 < share < 1:
            steps = min(max(steps, 1), width * 2 - 1)
        full, half = divmod(steps, 2)
        tones = (PETAL, ROSE, ORCHID, WINE, PLUM) if self.light else (PLUM, WINE, ORCHID, ROSE, PETAL)
        text = Text()
        for index, sign in enumerate(self.g.full * full + (self.g.half if half else "")):
            text.append(sign, tones[index * len(tones) // width])
        return text.append(self.g.rest * (width - full - half), "line")

    def severity(self, name: str, width: int = 8) -> Text:
        sign = getattr(self.g, name, " ")
        return Text.assemble((f"{sign} {name}", SEVERITY.get(name, "")), " " * (width - len(name)))

    def totals(self, counts: dict[str, int]) -> Text:
        """``1 critical  2 high``, each in its colour."""
        parts = [Text(f"{getattr(self.g, name)} {n} {name}", style=SEVERITY[name]) for name, n in counts.items() if n]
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

    def open(self, *facts: tuple[str, str]) -> None:
        """Begin a guided start: the knot stays on top while questions are asked."""
        self.stage = list(facts)

    def answer(self, label: str, value: str) -> None:
        """Note what was chosen on the start screen."""
        if self.stage is not None:
            self.stage.append((label, value))

    def staged(self, body: RenderableType) -> RenderableType:
        """``body`` below the start screen, when one is open and there is room."""
        top = None
        if self.stage is not None:
            top = self.hero(self.stage, len(self.console.render_lines(body, pad=False)) + 3)
        return self.page(body if top is None else Group(Text(), Padding(top, (0, 0, 0, 2)), Text(), body))

    def close(self) -> None:
        """End the guided start."""
        self.stage = None

    def head(self, *facts: str, right: str = "") -> None:
        self.gap()
        self.put(self.title(*facts, right=right))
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
        return self.console.status(Text(text, style="dim"), spinner="dots", spinner_style="medium")

    def note(self, text: str, style: str = WARN) -> None:
        """Something the person should know, on standard error so that piped output stays clean."""
        self.blank = False
        if self.err.is_terminal:
            self.err.print(Padding(Text(safe(text), style=style), (0, 0, 0, 2)), width=min(self.err.width, WIDTH + 2))
        else:
            self.err.print(Text(safe(text)), soft_wrap=True)

    def version(self) -> str:
        return f"spectra {__version__}"
