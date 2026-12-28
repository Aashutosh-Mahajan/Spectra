"""``audit``, ``scan`` and ``ci``."""

from __future__ import annotations

import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

import click
from rich.table import Table
from rich.text import Text

from spectra_audit.cli.common import (
    Problem,
    able,
    agent_options,
    check_targets,
    command,
    find_agent,
    finish,
    folder,
    known_agents,
    output,
    project_root,
    scan_project,
    scope,
    settings,
    state,
    unasked,
)
from spectra_audit.cli.look import Look, safe
from spectra_audit.core import git, memory
from spectra_audit.core.config import DEPTHS, Config, validate
from spectra_audit.core.text import plural

if TYPE_CHECKING:
    from spectra_audit.agents.base import Agent
    from spectra_audit.audit.run import Worker
    from spectra_audit.audit.stages import Scanned

_DEPTHS = {"quick": "the riskiest files", "standard": "everything relevant, related lenses together",
           "deep": "one lens at a time, the most thorough"}


@command()
@folder
@agent_options
@scope
@output
@click.option("--dry-run", is_flag=True, help="Show the plan and stop.")
@unasked
@click.pass_obj
def audit(look: Look, path: Path, diff: str, history: bool, fresh: bool, allow_open_agent: bool, targets: tuple[Path, ...],
          kind: str | None, dry_run: bool, yes: bool, **chosen: Any) -> int:
    """Audit a project with a coding agent.

    Spectra scans the code, splits it into sessions and runs your agent once for each, in an empty folder outside the project.
    Other sessions then try to refute what was found. Without options it asks for the agent, the model and the depth.

    Run the same command again to go on after an interruption: finished sessions are not repeated.
    """
    from spectra_audit.audit import stages
    from spectra_audit.audit.run import Audit
    from spectra_audit.cli.board import Board
    from spectra_audit.cli.pick import Cancelled, agree

    look = look.aside() if kind else look
    root = project_root(path)
    check_targets(targets)
    config = settings(look, root, **chosen)
    ask = look.live and sys.stdin.isatty() and not (yes or kind or dry_run)
    if ask:
        look.gap()
        look.open(("project", " ".join([root.name, *(f"({c})" for c in _commit(root))])))
    else:
        look.head(root.name, *_commit(root))
    hunter = verifier = None
    if config.agent or not dry_run:
        hunter = _hunter(look, config, ask, allow_open_agent)
        verifier = _verifier(config, allow_open_agent)
    scanned = scan_project(look, root, config, diff, history)
    if ask and not chosen["depth"]:
        config.depth = _pick_depth(look, scanned, config)
    units, left_out = scanned.outlook(config)
    plan = _plan(look, scanned, config, None if ask else hunter, units, left_out)
    if ask:
        if not agree(look, look.facts(plan), len(plan) + 1, "Start the audit?"):
            raise Cancelled
        look.close()
        look.put(look.title(root.name, hunter.label))
        look.gap()
    look.put(look.facts(plan))
    look.gap()
    if dry_run:
        _show_units(look, units)
        return 0
    ready = stages.prepare(root, config, diff, scanned=scanned)
    models = {**state().get("models", {}), hunter.agent.id: hunter.model}
    state({"agent": hunter.agent.id, "depth": config.depth, "models": models})
    work = Audit(ready.store, hunter, verifier, config.jobs, config.session_timeout, fresh)
    halt = Board(look, work, root.name, f"{hunter.label}, {config.depth}").follow()
    _, code = finish(look, root, ready.store, halt, targets, kind, bool(chosen["fail_on"]))
    ready.store.close()
    return code


def _commit(root: Path) -> list[str]:
    from spectra_audit.core import git

    head = git.head(root)
    return [" ".join(filter(None, (head.get("branch"), head.get("commit"))))] if head else []


# -- who audits -----------------------------------------------------------

def _hunter(look: Look, config: Config, ask: bool, allow_open: bool) -> Worker:
    """The agent and model from the options, the settings, the last time, or the person."""
    from spectra_audit.audit.run import Worker

    known, before = known_agents(config), state()
    usable = [a for a in known.values() if a.headless and a.command()]
    last = next((a for a in usable if a.id == before.get("agent")), None)
    model = config.model
    if config.agent:
        agent = find_agent(known, config.agent)
    elif not usable:
        names = ", ".join(a.name for a in known.values() if a.headless)
        raise Problem(f"No coding agent was found. Spectra works with {names}. Install one of them, or run `spectra scan`, "
                      "which needs none.")
    elif ask:
        agent = _pick_agent(look, usable, last)
    elif last or len(usable) == 1:
        agent = last or usable[0]
        model = model or before.get("models", {}).get(agent.id, "")
    else:
        raise Problem(f"Several agents are installed: {', '.join(a.id for a in usable)}. Pick one with --agent.")
    if ask and agent.isolation == "open" and not allow_open:
        allow_open = _trusts(look, agent)
    able(agent, allow_open)
    if config.effort and config.effort not in agent.efforts:
        raise Problem(f"{agent.name} has no effort level {config.effort!r}."
                      + (f" It has {', '.join(agent.efforts)}." if agent.efforts else ""))
    if ask:
        look.answer("agent", agent.name)
        _offer_connection(look, agent)
        model = model or _pick_model(look, agent, before.get("models", {}).get(agent.id))
        look.answer("model", model or f"the default of {agent.name}")
    return Worker(agent, model, config.effort)


def _verifier(config: Config, allow_open: bool) -> Worker | None:
    """Who gives the second opinions, when that is somebody else."""
    from spectra_audit.audit.run import Worker

    if not config.verify_with:
        return None
    name, _, model = config.verify_with.partition(":")
    return Worker(able(find_agent(known_agents(config), name), allow_open), model)


def _pick_agent(look: Look, usable: list[Agent], last: Agent | None) -> Agent:
    from spectra_audit.agents.connect import registered
    from spectra_audit.cli.pick import Option, choose

    with ThreadPoolExecutor(len(usable)) as pool:
        versions = list(pool.map(lambda a: a.version(), usable))
    facts = [", ".join(filter(None, ("connected" if registered(a) else "", a.note))) for a in usable]
    options = [Option(a, a.name, [v, f]) for a, v, f in zip(usable, versions, facts, strict=True)]
    return choose(look, "Which agent should do the audit?", options, usable.index(last) if last else 0)


def _pick_model(look: Look, agent: Agent, last: str | None) -> str:
    from spectra_audit.cli.pick import Option, choose

    with look.busy(f"Asking {agent.name} for its models"):
        models = agent.models()
    options = [Option(m.id, m.name or m.id, [m.id if m.name and m.name.lower() != m.id else "", m.note]) for m in models]
    # A short name from last time, such as haiku, starts at the version it stands for now.
    start = next((i for i, o in enumerate(options) if o.value == last), None)
    if start is None:
        start = next((i for i, o in enumerate(options) if last and last in o.value.split("-")), 0)
    picked = choose(look, f"Which {agent.name} model?", [*options, Option(None, "Another one", ["type its id"])], start)
    if picked is None:
        picked = click.prompt("  Model id").strip()
        validate(Config(model=picked))
    return picked


def _trusts(look: Look, agent: Agent) -> bool:
    from spectra_audit.cli.pick import confirm

    look.note(f"{agent.name} cannot be kept from running commands while it reads the code, and code can carry instructions.")
    return confirm(look, "Do you trust this code?", default=False)


def _offer_connection(look: Look, agent: Agent) -> None:
    """Once per agent: register the MCP server, so that audits can also be asked for inside the agent."""
    from spectra_audit.agents import connect as link
    from spectra_audit.cli.pick import confirm
    from spectra_audit.cli.setup import register

    asked = state().get("asked", [])
    if agent.id in asked or agent.place.path is None or link.temporary() or link.registered(agent):
        return
    state({"asked": [*asked, agent.id]})
    if confirm(look, f"Register Spectra inside {agent.name} too, so you can ask it for audits there?"):
        register(look, agent)


# -- what will happen -----------------------------------------------------

def _pick_depth(look: Look, scanned: Scanned, config: Config) -> str:
    from spectra_audit.cli.pick import Option, choose

    options = []
    for name in DEPTHS:
        units, _ = scanned.outlook(replace(config, depth=name))
        lines = sum(u.lines for u in units)
        options.append(Option(name, name.capitalize(), [plural(len(units), "session"), f"{lines:,} lines", _DEPTHS[name]]))
    last = state().get("depth")
    return choose(look, "How deep?", options, DEPTHS.index(last if last in DEPTHS else config.depth))


def _plan(look: Look, scanned: Scanned, config: Config, hunter: Worker | None, units: list, left_out: list,
          ) -> list[tuple[str, Any]]:
    """What is about to happen, in numbers that are known."""
    from spectra_audit.audit import judge, recon
    from spectra_audit.audit.plan import DEPTH
    from spectra_audit.core.inventory import language_name

    data = recon.brief(scanned.inventory)
    languages = ", ".join(language_name(lang) for lang, _ in data["languages"][:3])
    rows: list[tuple[str, Any]] = [("Agent", hunter.label)] if hunter else []
    rows += [("Project", f"{plural(data['files'], 'file')}, {data['lines']:,} lines" + (f", {languages}" if languages else "")),
             ("Scan", look.totals(judge.counts(scanned.result.findings)))]
    if units:
        together = f", {min(memory.parallelism(config.jobs), len(units))} at a time" if len(units) > 1 else ""
        lines = sum(u.lines for u in units)
        rows.append(("Plan", f"{config.depth}: {plural(len(units), 'session')} to read {lines:,} lines{together}, "
                     + ("then second opinions and a summary" if DEPTH[config.depth].summary else "then second opinions")))
        if left_out:
            left = f"{plural(len(left_out), 'lower-risk session')} left out by the limit of this depth"
            rows.append(("", Text(left, style="dim")))
        rows.append(("Cost", Text("counts against the plan or API budget of the agent", style="dim")))
    else:
        rows.append(("Plan", "nothing here needs an agent"))
    return rows


def _show_units(look: Look, units: list) -> None:
    table = Table.grid(padding=(0, 2, 0, 0))
    for number, unit in enumerate(units, 1):
        table.add_row(Text(str(number), style="dim"), safe(unit.title), Text(f"{unit.lines:,} lines", style="dim"),
                      Text(", ".join(unit.lenses), style="dim"))
    if units:
        look.put(table)
        look.gap()


# -- without an agent, and on a build server ------------------------------

@command()
@folder
@scope
@output
@click.pass_obj
def scan(look: Look, path: Path, diff: str, history: bool, targets: tuple[Path, ...], kind: str | None, **chosen: Any) -> int:
    """Static scan only: seconds, no agent.

    Follows untrusted input through the code, looks for credentials, risky configuration and vulnerable dependencies. The result
    is a list of leads that nobody has reviewed. Defects in logic and permissions need `spectra audit`.
    """
    from spectra_audit.audit import stages

    look = look.aside() if kind else look
    root = project_root(path)
    check_targets(targets)
    config = settings(look, root, **chosen)
    look.open(("project", root.name), ("mode", "static scan, no agent"))
    scanned = scan_project(look, root, config, diff, history)
    look.close()
    ready = stages.prepare(root, config, diff, agents=False, scanned=scanned)
    _, code = finish(look, root, ready.store, None, targets, kind, bool(chosen["fail_on"]))
    ready.store.close()
    return code


@command()
@folder
@agent_options
@scope
@output
@click.option("--full", is_flag=True, help="The whole project, also in a pull request.")
@click.option("--staged", is_flag=True, help="For a commit hook: only tracked files that changed since the last commit.")
@click.pass_obj
def ci(look: Look, path: Path, diff: str, history: bool, fresh: bool, allow_open_agent: bool, targets: tuple[Path, ...],
       kind: str | None, full: bool, staged: bool, **chosen: Any) -> int:
    """Scan for a build: annotations, SARIF and an exit code.

    In a pull request only the change is judged. The static scan needs no key and no agent. With --agent the change is also
    audited by that agent, which must be installed and signed in on the build server.

    Exit codes: 0 passed, 1 findings at or above --fail-on (default: high), 2 wrong usage, 3 the agent could not finish.
    """
    from spectra_audit.audit import stages
    from spectra_audit.audit.run import Audit
    from spectra_audit.cli import build
    from spectra_audit.cli.board import Board

    look = look.aside() if kind else look
    root = project_root(path)
    check_targets(targets)
    config = settings(look, root, **chosen)
    config.agent = chosen["agent"]  # a build only pays for an agent when its own command says so
    hunter, halt, reason = None, None, ""
    if config.agent and not (reason := build.without_secrets(find_agent(known_agents(config), config.agent))):
        hunter = _hunter(look, config, False, allow_open_agent)
    since = "" if full else git.STAGED if staged else diff or build.base_ref()
    with build.plain_output(look):
        scanned = scan_project(look, root, config, since, history)
        if reason:
            scanned.result.notes.insert(0, f"{reason}, so there is no key for the agent. This is the static scan alone.")
        ready = stages.prepare(root, config, since, agents=hunter is not None, scanned=scanned)
        if hunter:
            work = Audit(ready.store, hunter, _verifier(config, allow_open_agent), config.jobs, config.session_timeout, fresh)
            halt = Board(look, work, root.name, hunter.label).follow()
        report, code = finish(look, root, ready.store, halt, targets, kind, True)
    build.publish(look, report, targets)
    ready.store.close()
    return code


COMMANDS = (audit, scan, ci)
