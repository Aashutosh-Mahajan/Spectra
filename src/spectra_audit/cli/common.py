"""What several commands share: options, settings, and turning a finished run into output."""

from __future__ import annotations

import json
import os
import sys
from contextlib import closing
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

import click

from spectra_audit.cli.help import Command, Place
from spectra_audit.cli.look import Look
from spectra_audit.core import config
from spectra_audit.core.models import SEVERITIES

if TYPE_CHECKING:
    from spectra_audit.agents.base import Agent
    from spectra_audit.audit.run import Halt
    from spectra_audit.audit.stages import Scanned
    from spectra_audit.core.store import Store
    from spectra_audit.report.model import Report

FOLDER = Place(exists=True, file_okay=False, path_type=Path)
FILE = Place(dir_okay=False, path_type=Path)
FORMATS = ("md", "html", "json", "sarif", "pdf")
FAILED, USAGE, INCOMPLETE, STOPPED = 1, 2, 3, 130  # exit codes

_ALIASES = {"claude-code": "claude", "agy": "antigravity", "github-copilot": "copilot", "windsurf": "devin", "kiro-cli": "kiro"}


class Problem(click.ClickException):
    """Something the person has to change. Shown without a traceback."""

    exit_code = USAGE


# -- options --------------------------------------------------------------

command = partial(click.command, cls=Command)


def _together(*options):
    def add(function):
        for option in reversed(options):
            function = option(function)
        return function
    return add


folder = click.argument("path", type=FOLDER, default=".")
project = click.option("--path", type=FOLDER, default=".", metavar="FOLDER", help="The project. Default: this folder.")
which_run = click.option("--run", "run_id", metavar="RUN", default="", help="An earlier run, see `spectra runs`.")
unasked = click.option("--yes", "-y", is_flag=True, help="Do not ask anything.")

agent_options = _together(
    click.option("--agent", "-a", metavar="AGENT", default="", help="The agent that audits. `spectra agents` lists them."),
    click.option("--model", "-m", metavar="MODEL", default="", help="Its model. `spectra models AGENT` lists them."),
    click.option("--effort", metavar="LEVEL", default="", help="Reasoning effort, for agents that have levels."),
    click.option("--depth", "-d", type=click.Choice(config.DEPTHS), metavar="DEPTH",
                 help="How much is read: quick, standard or deep. Default: standard."),
    click.option("--lens", "lenses", metavar="LENS", multiple=True,
                 help="Only this kind of defect. Repeatable, see `spectra skills`."),
    click.option("--jobs", "-j", type=click.IntRange(1, 16), metavar="N", help="Sessions that run at the same time. Default: 3."),
    click.option("--verify-with", metavar="AGENT[:MODEL]", default="", help="Another agent for the second opinions."),
    click.option("--max-units", type=click.IntRange(1), metavar="N", help="At most this many hunting sessions."),
    click.option("--session-timeout", metavar="SECONDS", type=click.IntRange(60),
                 help="Longest a session may take. Default: 900."),
    click.option("--fresh", is_flag=True, help="Do not reuse sessions of earlier audits."),
    click.option("--allow-open-agent", is_flag=True,
                 help="Accept an agent that cannot be kept from running commands. Only for code you trust."),
)
scope = _together(
    click.option("--diff", metavar="REF", default="", help="Only what changed since this branch or commit."),
    click.option("--only", metavar="GLOB", multiple=True, help="Only these files or folders. Repeatable."),
    click.option("--exclude", metavar="GLOB", multiple=True, help="Not these files or folders. Repeatable."),
    click.option("--include", metavar="GLOB", multiple=True,
                 help="Also these, although they are skipped by default as third-party, generated or build output. Repeatable."),
    click.option("--offline", is_flag=True, help="Do not look up known vulnerabilities at osv.dev."),
    click.option("--history", is_flag=True, help="Also search the git history for credentials."),
    click.option("--untrusted", is_flag=True,
                 help="Ignore the project's own settings, baseline and ignore comments. For code that is not yours."),
)
output = _together(
    click.option("--output", "-o", "targets", metavar="FILE", multiple=True, type=FILE,
                 help="Also write a report here. The ending picks the format: .md .html .json .sarif .pdf. Repeatable."),
    click.option("--format", "kind", type=click.Choice(FORMATS[:4]), metavar="FORMAT",
                 help="Print the report to standard output: md, html, json or sarif."),
    click.option("--fail-on", type=click.Choice([*SEVERITIES, "never"]), metavar="SEVERITY",
                 help="Exit with 1 for findings of this severity or above: critical, high, medium, low, info or never."),
)


# -- the project and its settings -----------------------------------------

def project_root(path: Path) -> Path:
    from spectra_audit.core import paths

    root = path.resolve()
    if paths.is_home(root):
        raise Problem(f"{root} is not a project. Change to a project folder, or pass its path.")
    return root


def settings(look: Look, root: Path, untrusted: bool = False, **chosen: Any) -> config.Config:
    """The settings files, with what was given on the command line on top."""
    result = config.load(root, trust=not untrusted)
    for notice in result.notices:
        look.note(notice)
    for name, value in chosen.items():
        if value not in (None, "", (), False):
            setattr(result, name, list(value) if isinstance(value, tuple) else value)
    if result.lenses:
        from spectra_audit import skills

        if unknown := [lens for lens in result.lenses if lens not in skills.lenses()]:
            raise Problem(f"Unknown lens {', '.join(unknown)}. Known: {', '.join(skills.lenses())}.")
    return config.validate(result)


def state(change: dict[str, Any] | None = None) -> dict[str, Any]:
    """What was chosen last time, to start from there."""
    path = config.user_dir() / "state.json"
    try:
        found = json.loads(path.read_text("utf-8"))
        found = found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        found = {}
    if change:
        found.update(change)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(found, indent=2), "utf-8")
        except OSError:
            pass  # only a convenience
    return found


def tidy(path: Path) -> str:
    """A path of this person, with ``~`` for the home folder."""
    try:
        return "~" + os.sep + str(path.relative_to(Path.home()))
    except ValueError:
        return str(path)


# -- agents ---------------------------------------------------------------

def known_agents(chosen: config.Config | None = None) -> dict[str, Agent]:
    from spectra_audit.agents import catalog

    try:
        return catalog.agents((chosen or config.load(Path.cwd(), trust=False)).custom_agents)
    except ValueError as exc:
        raise Problem(str(exc)) from None


def find_agent(known: dict[str, Agent], name: str) -> Agent:
    wanted = name.strip().lower()
    agent = known.get(_ALIASES.get(wanted, wanted))
    if agent is None:
        raise Problem(f"Unknown agent {name!r}. Known: {', '.join(known)}.")
    return agent


def able(agent: Agent, allow_open: bool) -> Agent:
    """The agent, unless it cannot audit. Then the reason is the error."""
    if not agent.headless:
        raise Problem(f"{agent.name} cannot be started from here. Connect it with `spectra connect {agent.id}` and ask it "
                      "for an audit from inside.")
    if not agent.command():
        raise Problem(f"{agent.name} is not installed: there is no `{agent.binary}` on your PATH. See {agent.site}")
    if agent.isolation == "open" and not allow_open:
        raise Problem(f"{agent.name} cannot be kept from running commands while it reads the code, and code can carry "
                      "instructions. If you trust this code, add --allow-open-agent.")
    return agent


# -- from a scan to a report ----------------------------------------------

def scan_project(look: Look, root: Path, chosen: config.Config, diff: str, history: bool) -> Scanned:
    from spectra_audit.audit import stages
    from spectra_audit.cli.board import scanning

    with scanning(look) as tell:
        found = stages.scan_project(root, chosen, diff, tell, history)
    if not found.inventory.files:
        raise Problem(f"There is nothing to audit in {root}.")
    return found


def export(report: Report, targets: tuple[Path, ...], kind: str | None) -> None:
    """The files that were asked for by name, and the report for standard output."""
    from spectra_audit import report as reports
    from spectra_audit.report import pdf

    for target in targets:
        if target.suffix.lower() == ".pdf":
            pdf.write(report, target)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(reports.render(report, _ending(target)), "utf-8", newline="\n")
    if kind:
        sys.stdout.flush()
        sys.stdout.buffer.write(reports.render(report, kind).encode())
        sys.stdout.flush()


def _ending(target: Path) -> str:
    return target.suffix.lstrip(".").lower()


def check_targets(targets: tuple[Path, ...]) -> None:
    """Say that a report cannot be written before the work is done, not after."""
    for target in targets:
        if _ending(target) not in FORMATS:
            raise Problem(f"{target}: the ending must be one of {', '.join('.' + f for f in FORMATS)}.")
        if _ending(target) == "pdf":
            from spectra_audit.report import pdf

            pdf.need()


def finish(look: Look, root: Path, store: Store, halt: Halt | None, targets: tuple[Path, ...], kind: str | None, gate: bool,
           ) -> tuple[Report, int]:
    """Write the reports, show the result and work out the exit code."""
    from spectra_audit import report as reports
    from spectra_audit.cli import show
    from spectra_audit.report import pdf

    files = reports.write(root, store)
    report = reports.load(store, store.path.parent.name)
    export(report, targets, kind)
    shared, problem = (None, "")
    if not os.environ.get("CI"):
        shared, problem = pdf.beside(report, files["html"].parent)
    show.result(look, report, [*([shared] if shared else []), files["html"], files["md"], *targets], halt, gate)
    if problem:
        look.tell(False, "No PDF", problem)
    if halt and halt.reason == "stopped":
        return report, STOPPED
    if gate and not report.gate.passed:
        return report, FAILED
    return report, INCOMPLETE if halt or not report.complete else 0


def last_run(root: Path, run_id: str = "") -> Store:
    """The record of the newest run, or of the one that was named."""
    from spectra_audit.core.store import open_run

    found = open_run(root, run_id)
    if found is None:
        raise Problem(f"There is no run {run_id} of this project. `spectra runs` lists them." if run_id else
                      "This project was not audited yet. Run `spectra` or `spectra scan` first.")
    return found[1]


def last_report(root: Path, run_id: str = "") -> Report:
    from spectra_audit.report import load

    with closing(last_run(root, run_id)) as store:
        return load(store, store.path.parent.name)
