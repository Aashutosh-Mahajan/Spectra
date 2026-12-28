"""``--help`` in the same look as everything else."""

from __future__ import annotations

import os
import re
from difflib import get_close_matches
from pathlib import Path

import click
from rich.table import Table
from rich.text import Text

from spectra_audit import __version__
from spectra_audit.cli.look import Look

ADDRESS = re.compile(r"(?:https?|ssh|git)://|git@[\w.-]+:")


class Place(click.Path):
    """A path. ``~`` works in every shell, and the address of a repository gets a hint."""

    def convert(self, value, param: click.Parameter | None, ctx: click.Context | None):
        text = os.fspath(value)
        if ADDRESS.match(text):
            raise click.UsageError("Spectra audits folders. Clone the repository first, then run `spectra FOLDER --untrusted`.")
        return super().convert(os.path.expanduser(text), param, ctx)


def _render(draw) -> str:
    look = Look()
    with look.console.capture() as capture:
        draw(look)
    return capture.get().rstrip()


def _columns(look: Look, rows: list[tuple[str, str]], first: int) -> None:
    table = Table.grid(padding=(0, 2, 0, 0))
    table.add_column(no_wrap=True, min_width=first)
    table.add_column(ratio=1)
    for name, text in rows:
        table.add_row(Text(name, style="bold"), Text(text))
    look.put(table)


def _worded(text: str) -> str:
    """Click's formulas for number ranges, in words."""
    text = re.sub(r"\s*\[(\d+)<=x<=(\d+)\]", r" From \1 to \2.", text)
    return re.sub(r"\s*\[x>=(\d+)\]", lambda m: "" if m[1] in "01" else f" At least {m[1]}.", text)


class Command(click.Command):
    """One command. Its docstring is the explanation, its options are listed below."""

    def get_help(self, ctx: click.Context) -> str:
        def draw(look: Look) -> None:
            look.head()
            args = " ".join(p.make_metavar(ctx) for p in self.params if isinstance(p, click.Argument))
            look.put(Text(f"spectra {self.name} {args}".rstrip(), style="bold"))
            look.gap()
            for part in (self.help or "").split("\n\n"):
                look.put(" ".join(part.split()))
                look.gap()
            rows = [record for p in self.params if isinstance(p, click.Option) and (record := p.get_help_record(ctx))]
            if rows:
                look.put(Text("Options", style="dim"))
                _columns(look, [(name, _worded(text)) for name, text in rows], 26)
        return _render(draw)


class Group(click.Group):
    """The program itself. ``spectra FOLDER`` audits that folder."""

    command_class = Command
    sections: dict[str, list[str]] = {}

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        """A folder or an option of ``audit`` in the first place means ``audit``."""
        if args and args[0] not in self.commands and args[0] not in ("-h", "--help", "-V", "--version") and (
                args[0].startswith("-") or ADDRESS.match(args[0]) or Path(os.path.expanduser(args[0])).is_dir()):
            args = ["audit", *args]
        return super().parse_args(ctx, args)

    def resolve_command(self, ctx: click.Context, args: list[str]) -> tuple[str | None, click.Command | None, list[str]]:
        if args[0] not in self.commands:
            near = get_close_matches(args[0], self.commands, 1)
            raise click.UsageError(f"There is no command and no folder {args[0]!r}."
                                   + (f" Did you mean `spectra {near[0]}`?" if near else " `spectra --help` lists the commands."))
        return super().resolve_command(ctx, args)

    def get_help(self, ctx: click.Context) -> str:
        def draw(look: Look) -> None:
            if not look.banner(("version", __version__), ("start", "spectra")):
                look.head(__version__)
            look.put("Audits a codebase for security and reliability defects, with the coding agent you already use.")
            look.gap()
            _columns(look, [("spectra", "choose an agent and a model, then audit this folder"),
                            ("spectra COMMAND --help", "explain one command")], 26)
            for title, names in self.sections.items():
                look.gap()
                look.put(Text(title, style="dim"))
                _columns(look, [(name, self.commands[name].get_short_help_str(90).rstrip(".")) for name in names], 26)
        return _render(draw)
