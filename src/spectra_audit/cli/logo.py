"""The knot of the reports and the name beside it, drawn with characters."""

from __future__ import annotations

from functools import lru_cache

from rich.console import RenderableType
from rich.table import Table
from rich.text import Text

from spectra_audit.brand import GAP, NIGHT, PALETTE, PLUM, REACH, WIDTH, arcs, point

BIG, SMALL = (32, 15), (22, 11)
_LOOKS = ((0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75), (0.5, 0.5))  # where in a half cell to look
# Characters are too coarse for seven threads. Four bands keep what the eye sees of them: a bright line between dark edges.
_BANDS = ((0.13, 5), (0.23, 4), (0.36, 3), (WIDTH, 1))
_FINE = 150  # places across the pattern that the picture is taken from
_LETTERS = {
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "C": ("01111", "10000", "10000", "10000", "10000", "10000", "01111"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
}
_NAME = ["0".join(_LETTERS[letter][row] for letter in "SPECTRA") for row in range(7)] + ["0" * 41]


@lru_cache(maxsize=1)
def _pattern() -> list[int]:
    """The woven ribbon of the reports as a square of small places: its colour there, or 0."""
    places = [0] * (_FINE * _FINE)
    scale = _FINE / 2 / REACH
    for over, first, last in arcs():
        half = WIDTH / 2 + (GAP if over else 0)
        across = int(half * 2 * scale * 1.6)
        for step in range(301):
            u = first + (last - first) * step / 300
            for part in range(across + 1):
                aside = (part / across * 2 - 1) * half
                x, y = point(u, aside)
                place = int((y + REACH) * scale) * _FINE + int((x + REACH) * scale)
                inside = abs(aside) <= WIDTH / 2
                places[place] = next(tone for edge, tone in _BANDS if abs(aside) <= edge) if inside else 0
    return places


@lru_cache(maxsize=4)
def knot(size: tuple[int, int] = BIG, light: bool = False) -> tuple[Text, ...]:
    """The knot as it is in the reports, one text per line."""
    width, height = size
    pattern, middle = _pattern(), _FINE / 2
    scale = _FINE / min(width, height * 2)

    def tone(column: int, row: int) -> int:
        """The colour in the middle of this half cell, if most of it is ribbon. 0 is the background."""
        votes = [0] * 6
        for right, down in _LOOKS:
            x, y = int((column + right - width / 2) * scale + middle), int((row + down - height) * scale + middle)
            votes[pattern[y * _FINE + x] if 0 <= x < _FINE and 0 <= y < _FINE else 0] += 1
        x, y = int((column + 0.5 - width / 2) * scale + middle), int((row + 0.5 - height) * scale + middle)
        best = pattern[y * _FINE + x] if votes[0] < 3 and 0 <= x < _FINE and 0 <= y < _FINE else 0
        if votes[0] < 3 and not best:
            best = votes.index(max(votes[1:]), 1)
        return 6 - best if light and best else best

    rows = []
    for row in range(height):
        text = Text(no_wrap=True)
        for column in range(width):
            upper, lower = tone(column, row * 2), tone(column, row * 2 + 1)
            if upper and lower:
                text.append("▀", f"{PALETTE[upper]} on {PALETTE[lower]}")
            elif upper or lower:
                text.append("▀" if upper else "▄", PALETTE[upper or lower])
            else:
                text.append(" ")
        rows.append(text)
    return tuple(rows)


def name(light: bool = False) -> list[Text]:
    """The word SPECTRA, four lines high."""
    def tone(row: int) -> str:
        return PALETTE[1 + row // 3] if light else PALETTE[5 - row // 3]

    rows = []
    for top in range(0, 8, 2):
        text = Text(no_wrap=True)
        for column in range(41):
            upper, lower = _NAME[top][column] == "1", _NAME[top + 1][column] == "1"
            if upper and lower:
                text.append("▀", f"{tone(top)} on {tone(top + 1)}")
            elif upper or lower:
                text.append("▀" if upper else "▄", tone(top if upper else top + 1))
            else:
                text.append(" ")
        rows.append(text)
    return rows


def hero(facts: list[tuple[str, str]], size: tuple[int, int], light: bool = False) -> RenderableType:
    """The knot, and beside it the name and what is known so far."""
    side = name(light)
    if size == BIG:
        side += [Text("Code audits, run by your own agent"), Text("─" * 41, style=PLUM if not light else NIGHT)]
    for label, value in facts[:size[1] - len(side)]:
        side.append(Text.assemble((label.ljust(10), "dim"), value, no_wrap=True, overflow="ellipsis"))
    above = (size[1] - len(side)) // 2
    side = [Text()] * above + side
    table = Table.grid(padding=(0, 4, 0, 0))
    table.add_column(no_wrap=True, width=size[0])
    table.add_column(no_wrap=True, overflow="ellipsis")
    for index, row in enumerate(knot(size, light)):
        table.add_row(row, side[index] if index < len(side) else Text())
    return table
