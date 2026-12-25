"""``rules``, ``skills``, ``clean`` and ``mcp``."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import click
from rich.table import Table
from rich.text import Text

from spectra_audit.cli.common import STOPPED, Problem, command, project, project_root, tidy, unasked
from spectra_audit.cli.look import Look
from spectra_audit.core import config
from spectra_audit.core.text import plural


@command()
@click.argument("rule", required=False)
@click.option("--lens", metavar="LENS", help="Only rules of this lens.")
@click.pass_obj
def rules(look: Look, rule: str | None, lens: str | None) -> None:
    """What the static scan looks for."""
    from spectra_audit import skills as library
    from spectra_audit.engine.scan import catalog

    entries = catalog()
    if rule:
        entry = next((e for e in entries if e.id == rule), None)
        if entry is None:
            near = [e.id for e in entries if rule.lower() in e.id][:6]
            raise Problem(f"There is no rule {rule}." + (f" Did you mean {', '.join(near)}?" if near else ""))
        look.head(entry.id)
        look.put(Text.assemble(look.severity(entry.severity, 0), f"  {entry.title}"),
                 Text(f"{entry.cwe}, {entry.lens}", style="dim"))
        for label, text in (("Why", entry.why), ("Fix", entry.fix)):
            if text:
                look.gap()
                look.put(Text(label, style="bold"), text)
        look.gap()
        look.put(Text(f"To accept one place, put a comment there: spectra: ignore[{entry.id}] and the reason.", style="dim"))
        look.gap()
        return
    names = {item.id: item.name for item in library.lenses().values()}
    chosen = [e for e in entries if not lens or e.lens == lens]
    if not chosen:
        raise Problem(f"No rules for {lens!r}. Lenses: {', '.join(names)}.")
    look.head(plural(len(chosen), "rule"))
    for group in sorted({e.lens for e in chosen}, key=list(names).index):
        look.put(Text(names[group], style="bold"))
        table = Table.grid(padding=(0, 2, 0, 0))
        table.add_column(no_wrap=True)
        table.add_column(no_wrap=True, min_width=30)
        table.add_column(ratio=1)
        for entry in (e for e in chosen if e.lens == group):
            table.add_row(look.severity(entry.severity), entry.id, Text(entry.title, style="dim"))
        look.put(table)
        look.gap()


@command()
@click.argument("lens", required=False)
@click.option("--lang", "langs", multiple=True, metavar="LANGUAGE", help="Only the parts for this language. Repeatable.")
@click.pass_obj
def skills(look: Look, lens: str | None, langs: tuple[str, ...]) -> None:
    """How agents are told to audit.

    Lists the lenses, or prints one. Your own go to ~/.spectra/skills as Markdown files of the same form. One with the id of a
    built-in lens replaces it.
    """
    from spectra_audit import skills as library

    known = library.lenses()
    if lens:
        if lens not in known:
            raise Problem(f"Unknown lens {lens!r}. Known: {', '.join(known)}.")
        click.echo(known[lens].render(langs))
        return
    look.head(plural(len(known), "lens", "lenses"))
    table = Table.grid(padding=(0, 2, 0, 0))
    table.add_column(no_wrap=True)
    table.add_column(no_wrap=True)
    table.add_column(ratio=1)
    for item in known.values():
        text = item.summary + ("" if item.origin == "built-in" else " (yours)")
        table.add_row(Text(look.g.full * 2, style=item.hue), item.id, Text(text, style="dim"))
    look.put(table)
    look.gap()


@command()
@click.option("--all", "everything", is_flag=True, help="Of every project, and the cached sessions.")
@unasked
@project
@click.pass_obj
def clean(look: Look, everything: bool, yes: bool, path: Path) -> int:
    """Delete Spectra's records of this project.

    Runs are kept in ~/.spectra and quote the code they audited. Reports in the project's .spectra folder are not touched.
    """
    import shutil

    from spectra_audit.audit import cache
    from spectra_audit.cli.pick import confirm
    from spectra_audit.core.store import project_dir

    folders = [config.user_dir() / "projects", cache.folder()] if everything else [project_dir(project_root(path))]
    folders = [f for f in folders if f.is_dir()]
    if not folders:
        look.put("There is nothing to delete.")
        return 0
    look.put(*(tidy(f) for f in folders))
    if not yes and not confirm(look, "Delete for good?", default=False):
        return STOPPED
    try:
        for folder in folders:
            shutil.rmtree(folder)
    except OSError as exc:
        raise Problem(f"{exc.filename} cannot be deleted ({exc.strerror}). Close the agents that are connected to Spectra and "
                      "try again.") from None
    look.tell(True, "Deleted")
    return 0


@command()
@click.option("--db", default="", metavar="FILE", help="A run record. Set for the sessions of an audit.")
@click.option("--unit", default="", metavar="UNIT", help="The session's unit in that run.")
@click.option("--agent", default="", metavar="NAME", help="Who is asking, for the report.")
@click.option("--home", default="", metavar="FOLDER", help="Used instead of ~/.spectra.")
@click.option("--limit", default=0, metavar="BYTES", help="The longest reply the agent takes. Longer ones come in parts.")
def mcp(db: str, unit: str, agent: str, home: str, limit: int) -> None:
    """The MCP server. Agents start it, not people.

    It speaks the Model Context Protocol on standard input and output. `spectra connect` registers it with your agents.
    """
    if home:
        os.environ["SPECTRA_HOME"] = home
    if sys.stdin.isatty():
        click.echo("This is the MCP server that coding agents start. `spectra connect` registers it. Ctrl+C ends it.", err=True)
    from spectra_audit.server.app import REPLY_LIMIT, serve

    serve(db, unit, agent, limit or REPLY_LIMIT)


COMMANDS = (rules, skills, clean, mcp)
