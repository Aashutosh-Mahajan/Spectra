"""Choosing from a list with the arrow keys, or by number where keys cannot be read."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from itertools import zip_longest
from typing import Any

import click
from rich.cells import cell_len
from rich.console import Group, RenderableType
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from spectra_audit.cli.look import Look, safe
from spectra_audit.cli.steady import Steady

_UP, _DOWN = {"\x1b[A", "\x1bOA", "\xe0H", "\x00H", "k"}, {"\x1b[B", "\x1bOB", "\xe0P", "\x00P", "j"}
_HOME, _END = {"\x1b[H", "\x1bOH", "\x1b[1~", "\xe0G"}, {"\x1b[F", "\x1bOF", "\x1b[4~", "\xe0O"}
_ENTER, _LEAVE = {"\r", "\n"}, {"\x1b", "q", "\x04"}


@dataclass
class Option:
    value: Any
    label: str
    facts: list[str] = field(default_factory=list)  # columns after the label


class Cancelled(click.exceptions.Exit):
    """The person left without choosing."""

    def __init__(self) -> None:
        super().__init__(0)  # leaving is a choice, not a failure


def _draw(look: Look, question: str, options: list[Option], at: int, chosen: set[int] | None) -> RenderableType:
    room = max(4, look.console.height - 6)
    if look.stage is not None and (size := look.room(min(len(options), 5) + 7)):
        room = max(5, look.console.height - 9 - size[1])
    first = min(max(0, at - room + 2), max(0, len(options) - room))
    table = [[safe(option.label), *(safe(fact, 70) for fact in option.facts)] for option in options]
    widths = [max(map(cell_len, column)) for column in zip_longest(*table, fillvalue="")]
    rows = []
    for index in range(first, min(first + room, len(options))):
        here = index == at
        # One line each, however narrow the window is: what does not fit is cut at the end.
        row = Text(f"{look.g.point if here else ' '}  ", style="bold", no_wrap=True, overflow="ellipsis")
        if chosen is not None:
            row.append(f"{look.g.on if index in chosen else look.g.off}  ", "not bold" if index in chosen else "not bold dim")
        for column, (text, width) in enumerate(zip(table[index], widths, strict=False)):
            row.append(text + " " * (width - cell_len(text) + 2), ("" if here else "not bold") if not column else
                       "not bold" if here else "not bold dim")
        row.rstrip()
        rows.append(row)
    part = f"{first + 1}-{first + room} of {len(options)}, " if room < len(options) else ""
    keys = part + "up/down to move, " + ("space to tick, " if chosen is not None else "") + "enter to confirm, esc to leave"
    menu = Group(Text(question, style="bold"), Text(), *rows, Text(), Text(keys, style="dim", no_wrap=True, overflow="ellipsis"))
    return look.staged(Padding(menu, (0 if look.blank or look.stage is not None else 1, 0, 0, 2)))


def _keys(look: Look, question: str, options: list[Option], at: int, chosen: set[int] | None) -> tuple[int, set[int]]:
    """Run the list until the person confirms."""
    with Steady(_draw(look, question, options, at, chosen), console=look.console, transient=True, auto_refresh=False) as live:
        while True:
            live.update(_draw(look, question, options, at, chosen), refresh=True)
            key = click.getchar()
            if key in _ENTER:
                return at, chosen or set()
            if key in _LEAVE:
                raise Cancelled
            if key in _UP:
                at = (at - 1) % len(options)
            elif key in _DOWN:
                at = (at + 1) % len(options)
            elif key in _HOME:
                at = 0
            elif key in _END:
                at = len(options) - 1
            elif key == " " and chosen is not None:
                chosen ^= {at}
            elif key.isdigit() and 0 < int(key) <= len(options):
                at = int(key) - 1


def _numbers(look: Look, question: str, options: list[Option]) -> None:
    look.put(Text(question, style="bold"))
    table = Table.grid(padding=(0, 2, 0, 0))
    for number, option in enumerate(options, 1):
        table.add_row(f"{number}", Text(safe(option.label)), *(Text(safe(f, 70), style="dim") for f in option.facts))
    look.put(table)


def choose(look: Look, question: str, options: list[Option], default: int = 0) -> Any:
    """One value from the list."""
    if look.live:
        return options[_keys(look, question, options, default, None)[0]].value
    _numbers(look, question, options)
    number = click.prompt("  Number", type=click.IntRange(1, len(options)), default=default + 1)
    return options[number - 1].value


def choose_many(look: Look, question: str, options: list[Option], ticked: set[int]) -> list[Any]:
    """Any number of values, the ticked ones to begin with."""
    if look.live:
        picked = _keys(look, question, options, 0, set(ticked))[1]
    else:
        _numbers(look, question, options)
        text = click.prompt("  Numbers, separated by commas", default=",".join(str(i + 1) for i in sorted(ticked)) or "none")
        picked = {int(part) - 1 for part in text.replace(" ", ",").split(",") if part.isdigit() and 0 < int(part) <= len(options)}
    return [option.value for index, option in enumerate(options) if index in picked]


def agree(look: Look, body: RenderableType, question: str) -> bool:
    """A last yes or no below something, with the start screen still on top."""
    if not look.live:
        look.put(body)
        return confirm(look, question)

    ask = Text.assemble((f"{look.g.point} ", "medium"), (question, "bold"), ("  enter to start, esc to leave", "dim"))
    page = look.staged(Padding(Group(body, Text(), ask), (0, 0, 0, 2)))
    with Steady(page, console=look.console, transient=True, auto_refresh=False):
        while True:
            key = click.getchar().lower()
            if key in _ENTER or key == "y":
                return True
            if key in _LEAVE or key == "n":
                return False


def confirm(look: Look, question: str, default: bool = True) -> bool:
    look.console.print(Text.assemble((f"  {question} ", "bold"), ("[Y/n] " if default else "[y/N] ", "dim")), end="")
    if not look.live:
        answer = sys.stdin.readline().strip().lower()
        look.gap()
        return default if not answer else answer.startswith("y")
    while True:
        key = click.getchar().lower()
        if key in _ENTER or key in ("y", "n"):
            answer = default if key in _ENTER else key == "y"
            look.console.print("yes" if answer else "no")
            return answer
        if key in _LEAVE:
            look.gap()
            raise Cancelled
