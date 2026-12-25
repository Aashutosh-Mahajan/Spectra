"""``connect``, ``disconnect``, ``agents``, ``models``, ``init`` and ``doctor``."""

from __future__ import annotations

import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING

import click
from rich.table import Table
from rich.text import Text

from spectra_audit.cli.common import Problem, command, find_agent, known_agents, project_root, tidy
from spectra_audit.cli.look import BAD, GOOD, WARN, Look, safe
from spectra_audit.core import config

if TYPE_CHECKING:
    from spectra_audit.agents.base import Agent

_DURING = {"sealed": "only Spectra's tools", "fenced": "other tools refused", "open": "can run commands"}


@command()
@click.argument("names", nargs=-1, metavar="[AGENT]...")
@click.option("--all", "everything", is_flag=True, help="Every agent that is installed.")
@click.option("--project", "shared", is_flag=True, help="Write to the files this project shares, for everyone who works on it.")
@click.option("--no-skill", is_flag=True, help="Do not install the skill that tells the agent when to use Spectra.")
@click.option("--print", "show_only", is_flag=True, help="Only show what would be added.")
@click.pass_obj
def connect(look: Look, names: tuple[str, ...], everything: bool, shared: bool, no_skill: bool, show_only: bool) -> int:
    """Register Spectra with your coding agents.

    Adds the Spectra MCP server to the agent's settings, so you can ask for an audit from inside it. Other settings are kept, and
    a copy of the file goes to ~/.spectra/backups.
    """
    from spectra_audit.agents import connect as link

    known = known_agents()
    root = project_root(Path(".")) if shared else None
    installed = [a for a in known.values() if a.installed() and (a.place.project if shared else a.place.path)]
    chosen = [find_agent(known, name) for name in names]
    look.head("connect")
    if everything:
        chosen = installed
    elif not chosen:
        chosen = _pick(look, installed, root)
    failed = 0
    for agent in chosen:
        if show_only:
            look.put(Text(agent.name, style="bold"))
            look.gap()
            look.copy(link.snippet(agent, root))
            look.gap()
        else:
            failed += not register(look, agent, root, not no_skill)
    if not show_only and failed < len(chosen):
        look.gap()
        look.put(Text("Restart the agent, then ask it to audit this project with Spectra.", style="dim"))
    look.gap()
    return 1 if failed else 0


def _pick(look: Look, installed: list[Agent], root: Path | None) -> list[Agent]:
    from spectra_audit.agents import connect as link
    from spectra_audit.cli.pick import Option, choose_many

    if not installed:
        raise Problem("No coding agent was found. `spectra agents` lists the ones Spectra knows.")
    if not look.live or not sys.stdin.isatty():
        raise Problem(f"Name the agents to connect, or pass --all. Installed: {', '.join(a.id for a in installed)}.")
    states = [link.registered(a, root) for a in installed]
    words = {True: "connected", None: "connected to another Spectra", False: ""}
    options = [Option(a, a.name, [words[s]]) for a, s in zip(installed, states, strict=True)]
    return choose_many(look, "Which agents should know Spectra?", options, {i for i, s in enumerate(states) if not s})


def register(look: Look, agent: Agent, root: Path | None = None, skill: bool = True) -> bool:
    """Connect one agent and say how it went."""
    from spectra_audit.agents import connect as link

    try:
        change = link.connect(agent, root, skill)
    except link.ConnectError as exc:
        look.tell(False, agent.name, str(exc))
        if isinstance(exc, link.Unsafe):
            look.gap()
            look.copy(exc.snippet)
            look.gap()
        return False
    word = {"unchanged": "was already connected", "updated": "updated", "added": "connected"}[change.action]
    look.tell(True, f"{agent.name} {word}", tidy(change.path))
    if agent.hint and change.action != "unchanged":
        look.put(Text(f"  {agent.hint}", style="dim"))
    return True


@command()
@click.argument("names", nargs=-1, metavar="[AGENT]...")
@click.option("--all", "everything", is_flag=True, help="Every agent that knows Spectra.")
@click.option("--project", "shared", is_flag=True, help="Remove it from the files this project shares.")
@click.pass_obj
def disconnect(look: Look, names: tuple[str, ...], everything: bool, shared: bool) -> int:
    """Remove Spectra from your coding agents."""
    from spectra_audit.agents import connect as link

    known = known_agents()
    root = project_root(Path(".")) if shared else None
    connected = [a for a in known.values() if link.registered(a, root) is not False]
    if not names and not everything:
        raise Problem(f"Name the agents, or pass --all. Connected: {', '.join(a.id for a in connected) or 'none'}.")
    chosen = connected if everything else [find_agent(known, name) for name in names]
    look.head("disconnect")
    failed = 0
    for agent in chosen:
        try:
            change = link.disconnect(agent, root, [a for a in connected if a not in chosen])
            look.tell(True, f"{agent.name} {'was not connected' if change.action == 'absent' else 'disconnected'}")
        except link.ConnectError as exc:
            failed += 1
            look.tell(False, agent.name, str(exc))
    if not chosen:
        look.put("No agent knows Spectra.")
    look.gap()
    return 1 if failed else 0


@command()
@click.pass_obj
def agents(look: Look) -> None:
    """Supported agents and what is installed."""
    from spectra_audit.agents.connect import registered

    known = list(known_agents().values())
    here = [a for a in known if a.installed()]
    with ThreadPoolExecutor(max(len(here), 1)) as pool:
        versions = dict(zip([a.id for a in here], pool.map(lambda a: a.version(), here), strict=True))
    look.head("agents")
    if here:
        table = Table.grid(padding=(0, 2, 0, 0))
        table.add_row(*(Text(title, style="dim") for title in ("Installed", "Agent", "Version", "Connected", "In an audit")))
        for agent in here:
            linked = registered(agent)
            table.add_row(
                agent.id, agent.name, versions[agent.id] or "yes",
                Text({True: "yes", None: "another Spectra"}.get(linked, "no"), style=GOOD if linked else "dim"),
                Text(_DURING[agent.isolation] if agent.headless and agent.command() else "works from inside", style="dim"),
            )
        look.put(table)
    else:
        look.put("No coding agent was found. `spectra scan` works without one.")
    look.gap()
    others = Table.grid(padding=(0, 2, 0, 0))
    others.add_row(Text("Also supported", style="dim"), "")
    for title, headless in (("Spectra starts them", True), ("They start Spectra", False)):
        names = [a.id for a in known if a not in here and a.headless is headless]
        if names:
            others.add_row(title, Text(", ".join(names)))
    look.put(others)
    look.gap()
    look.put(Text("`spectra connect` registers the MCP server. `spectra` starts an audit.", style="dim"))
    look.gap()


@command()
@click.argument("agent")
@click.pass_obj
def models(look: Look, agent: str) -> None:
    """Models an agent offers."""
    found = find_agent(known_agents(), agent)
    if not found.headless:
        raise Problem(f"The model of {found.name} is chosen inside it.")
    if not found.command():
        raise Problem(f"{found.name} is not installed. See {found.site}")
    with look.busy(f"Asking {found.name}"):
        offered = found.models()
    look.head(found.name)
    table = Table.grid(padding=(0, 3, 0, 0))
    for item in offered:
        name = safe(item.name) if item.name != item.id else ""
        table.add_row(safe(item.id) or "(none given)", name, Text(safe(item.note), style="dim"))
    look.put(table)
    look.gap()
    levels = f" Effort levels: {', '.join(found.efforts)}." if found.efforts else ""
    look.put(Text(f"Any other id that {found.name} accepts works too.{levels}", style="dim"))
    look.gap()


@command()
@click.option("--ci", "server", type=click.Choice(["github", "gitlab", "pre-commit"]), metavar="SERVER",
              help="Also set up a build: github, gitlab or pre-commit.")
@click.option("--force", is_flag=True, help="Overwrite files that exist.")
@click.pass_obj
def init(look: Look, server: str | None, force: bool) -> None:
    """Settings file and CI workflow.

    Writes spectra.toml. With `--ci github` it adds .github/workflows/spectra.yml, with `gitlab` or `pre-commit` it shows what to
    add to the file you have.
    """
    from spectra_audit.cli import templates

    root = project_root(Path("."))
    look.head("init")
    wanted = {root / config.PROJECT_FILE: config.TEMPLATE}
    if server == "github":
        wanted[root / ".github/workflows/spectra.yml"] = templates.GITHUB
    for path, text in wanted.items():
        name = path.relative_to(root).as_posix()
        if path.exists() and not force:
            look.put(Text(f"{look.g.dot} {name} exists and stays as it is", style="dim"))
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, "utf-8", newline="\n")
        look.tell(True, name)
    if server in ("gitlab", "pre-commit"):
        name, text = ((".gitlab-ci.yml", templates.GITLAB) if server == "gitlab"
                      else (".pre-commit-config.yaml", templates.PRE_COMMIT))
        look.gap()
        look.put(Text(f"Add this to {name}:", style="bold"))
        look.gap()
        look.copy(text)
    look.gap()


@command()
@click.pass_obj
def doctor(look: Look) -> int:
    """Check that everything works."""
    from spectra_audit.cli.doctor import examine

    look.head("doctor")
    signs = {"ok": (look.g.ok, GOOD), "warn": ("!", WARN), "bad": (look.g.bad, BAD)}
    table = Table.grid(padding=(0, 2, 0, 0))
    with look.busy("Checking"):
        lines = list(examine(known_agents().values(), Path.cwd()))
    for level, name, text in lines:
        sign, style = signs[level]
        table.add_row(Text(sign, style=style), name, Text(safe(text), style="dim" if level == "ok" else ""))
    look.put(table)
    look.gap()
    return int(any(level == "bad" for level, _, _ in lines))


COMMANDS = (connect, disconnect, agents, models, init, doctor)
