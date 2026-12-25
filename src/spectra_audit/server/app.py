"""The desk as an MCP server.

``spectra mcp`` is started in two ways. A coding agent the user works in starts
it without arguments and drives a whole audit through it. An audit session
started by ``spectra audit`` gets a run, a unit and only the tools its role needs.
"""

from __future__ import annotations

import functools
import inspect
import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal, get_type_hints

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field, TypeAdapter

from spectra_audit import __version__, skills
from spectra_audit.audit import judge, stages
from spectra_audit.core import config, git, paths
from spectra_audit.core.models import order
from spectra_audit.core.store import Store, open_run, runs
from spectra_audit.server.batch import several
from spectra_audit.server.desk import Desk, Refusal
from spectra_audit.server.pager import REPLY_LIMIT, Pager

INSTRUCTIONS = """\
Spectra audits a codebase for security and reliability defects. You are the auditor; Spectra plans the work, serves the \
code, checks your evidence and writes the report.

To audit a project: call spectra_start, then repeat spectra_next and do what it returns until it says the audit is \
complete. For a quick look without that loop, call spectra_scan. To discuss or fix earlier results, call spectra_findings.\
"""
SESSION_INSTRUCTIONS = "Call spectra_next once and carry out the assignment it returns. Finish with spectra_done."

_UNIT = "Id of your assignment, when several workers share the audit"
READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
RECORDS = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=False)

ROLES = {
    "hunt": ("next", "more", "read", "search", "trace", "files", "report", "dismiss", "done"),
    "verify": ("next", "more", "read", "search", "trace", "files", "verdict", "done"),
    "synthesize": ("next", "more", "findings", "read", "summary", "done"),
    "interactive": ("start", "next", "more", "read", "search", "trace", "files", "report", "dismiss", "verdict", "summary",
                    "done", "findings", "scan", "skill", "status"),
}

_MARKERS = (".git", "package.json", "pyproject.toml", "setup.py", "requirements.txt", "go.mod", "Cargo.toml", "pom.xml",
            "build.gradle", "composer.json", "Gemfile", "spectra.toml", "Dockerfile", ".sln", "Makefile", "main.tf")


_SPILLED = re.compile(r"""(?:</[\w:]+>\s*|\n[ \t]*)<(?:\w+:)?parameter name=["'](\w+)["']>\s*""")
_QUOTES = ("code", "pattern", "glob", "name")  # these hold text of the project, which may contain anything
_WEIGHTY = ("cvss", "severity", "confidence", "candidate", "besides", "same_as", "verdict", "unit")  # these decide the outcome


def as_meant(fn: Callable, given: dict[str, Any], in_code: Callable[[str], bool] = lambda text: False) -> dict[str, Any]:
    """The arguments of a call, with the ones a model wrote into the text of another put back in their place.

    Text is only taken apart when it names parameters of this tool that would
    otherwise have been left out. A project may contain such text on purpose, to
    speak for the agent that quotes it: what is ``in_code`` stays as it is, and
    whatever decides the outcome has to be sent again.
    """
    known = inspect.signature(fn).parameters
    meant = dict(given)
    for name, value in given.items():
        if not isinstance(value, str) or "<" not in value or name in _QUOTES:
            continue
        own, *spilled = _SPILLED.split(value)
        others = dict(zip(spilled[::2], spilled[1::2], strict=True))
        if (others and all(o in known and given.get(o) == known[o].default for o in others)
                and not any(in_code(f"parameter name={quote}{o}{quote}") for o in others for quote in "\"'")):
            if weighty := [o for o in others if o in _WEIGHTY]:
                raise Refusal(f"`{weighty[0]}` arrived inside the text of `{name}`. Send the call again with each parameter "
                              "on its own.")
            hints = get_type_hints(fn, include_extras=True)
            meant |= {other: _parsed(hints[other], _closed(other, text), other) for other, text in others.items()}
            value = own.rstrip()
        meant[name] = _closed(name, value)
    return meant


def _closed(name: str, text: str) -> str:
    return re.sub(rf"</(?:\w+:)?(?:{name}|parameter)>\s*\Z", "", text).rstrip() if text.rstrip().endswith(">") else text


def _parsed(kind: Any, text: str, name: str) -> Any:
    for read in (lambda: json.loads(text), lambda: text, lambda: [text]):
        try:
            return TypeAdapter(kind).validate_python(read())
        except ValueError:
            continue
    raise Refusal(f"`{name}` arrived inside the text of another parameter. Send the call again with each parameter on its own.")


def project_root(path: str, cwd: Path) -> Path:
    """The folder to audit, or a refusal when it is not clearly a project."""
    root = (cwd / (path or ".")).resolve()
    if not root.is_dir():
        raise Refusal(f"{root} is not a folder.")
    if paths.is_home(root):
        raise Refusal(f"{root} is not a project folder. Pass the path of the project to audit.")
    inside = not paths.is_home(cwd) and root.is_relative_to(cwd.resolve())
    if not inside and not any((root / marker).exists() for marker in _MARKERS):
        raise Refusal(f"{root} does not look like a project: no {', '.join(_MARKERS[:5])} or similar. "
                      "Pass the project's top folder.")
    return root


class Hub:
    """Finds the desk a call belongs to. Interactive servers open it on demand."""

    def __init__(self, cwd: Path, desk: Desk | None = None, agent: str = "", limit: int = REPLY_LIMIT) -> None:
        self.cwd, self.agent = cwd, agent
        self.pager = Pager(limit)
        self._desk = desk
        self._session = desk is not None  # it belongs to one unit of one run
        if desk:
            desk.limit = self.pager.limit

    def desk(self) -> Desk:
        """The audit that is open here, else the newest one of the project, which the command may have written since."""
        if not self._session and (self._desk is None or self._desk.store.get("stage") == "done"):
            self._latest()
        if self._desk is None:
            raise Refusal("No audit is open. Call spectra_start first.")
        return self._desk

    def _latest(self) -> None:
        try:
            root = self._desk.root if self._desk else project_root(".", self.cwd)
        except Refusal:
            return
        newest = next(iter(runs(root)), None)
        if newest and (self._desk is None or self._desk.store.path.parent != newest) and (found := open_run(root)):
            self._desk = self._open(root, found[1])

    def in_code(self, text: str) -> bool:
        """Whether an audited file contains this, spaces aside."""
        return self._desk is not None and self._desk.holds(text)

    def _open(self, root: Path, store: Store) -> Desk:
        return Desk(root, store, agent=self.agent, limit=self.pager.limit)

    def start(self, path: str, depth: str, lenses: list[str], diff: str) -> str:
        root = project_root(path, self.cwd)
        settings = config.load(root)
        settings.depth = depth or settings.depth
        settings.lenses = lenses or settings.lenses
        unknown = [name for name in settings.lenses if name not in skills.lenses()]
        if unknown:
            raise Refusal(f"Unknown lens {', '.join(unknown)}. Choose from: {', '.join(skills.lenses())}.")
        ready = stages.prepare(root, config.validate(settings), diff=diff)
        ready.store.set("mode", "interactive")
        ready.store.set("agent", self.agent)
        self._desk = self._open(root, ready.store)
        found = [f for f in order(ready.store.findings()) if f.counts]
        totals = ", ".join(f"{n} {name}" for name, n in judge.counts(found).items() if n) or "nothing"
        lines = sum(u.lines for u in ready.units)
        text = [f"Run {ready.run_id} on {root.name}: {len(ready.inventory.files)} files scanned, {totals} found so far.",
                f"Planned {len(ready.units)} audit units covering {lines:,} lines, then second opinions and a summary."]
        if ready.left_out:
            text.append(f"{len(ready.left_out)} lower-risk units do not fit this depth; a deeper run covers them.")
        text += ready.store.get("notes", [])[:5]
        text.append("Call spectra_next now." if ready.units else "There is nothing for an agent to read. Call spectra_next "
                    "to write the report.")
        return "\n".join(text)

    def scan(self, path: str, diff: str) -> str:
        root = project_root(path, self.cwd)
        ready = stages.prepare(root, config.load(root), diff=diff, agents=False)
        self._desk = self._open(root, ready.store)
        return ("Static scan only: these are leads with evidence, and nobody has reviewed them yet.\n"
                + self._desk.findings() + "\n" + "\n".join(ready.store.get("notes", [])[:5])).strip()


def build(hub: Hub, role: str = "interactive") -> MCPServer:
    """An MCP server with the tools of one role."""
    single = role != "interactive"
    server = MCPServer(
        "spectra", title="Spectra", version=__version__, log_level="WARNING",
        instructions=SESSION_INSTRUCTIONS if single else INSTRUCTIONS,
    )
    wanted = ROLES[role]

    def tool(name: str, title: str, annotations: ToolAnnotations, takes: tuple[str, str] | None = None) -> Callable:
        """Register a tool. ``takes`` names and describes the list, for a tool that takes several of a kind in one call."""
        def register(fn: Callable[..., str]) -> Callable[..., str]:
            if takes:
                one = fn
                fn = several(one, *takes, lambda given: one(**as_meant(one, given, hub.in_code)))

            @functools.wraps(fn)
            def call(*args, **kwargs) -> str:
                try:
                    return hub.pager.fit(fn(*args, **(kwargs if takes else as_meant(fn, kwargs, hub.in_code))),
                                         "assignment" if name == "next" else "reply")
                except (Refusal, config.ConfigError, git.GitError, skills.SkillError) as exc:
                    raise ToolError(str(exc)) from None
            if single:  # a session has one assignment and need not say which
                shown = inspect.signature(fn, eval_str=True)
                call.__signature__ = shown.replace(parameters=[p for p in shown.parameters.values() if p.name != "unit"])
            if name in wanted:
                server.tool(name=f"spectra_{name}", title=title, annotations=annotations, structured_output=False)(call)
            return fn
        return register

    @tool("start", "Start an audit", RECORDS)
    def start(
        path: Annotated[str, Field(description="Project folder. Default: the current one.")] = ".",
        depth: Annotated[Literal["", "quick", "standard", "deep"], Field(description="How much to read")] = "",
        lenses: Annotated[list[str], Field(description="Lens ids to use. Empty: all that fit.")] = [],  # noqa: B006
        diff: Annotated[str, Field(description="Audit only what changed since this git ref, e.g. main")] = "",
    ) -> str:
        """Scan a project and plan its audit. Afterwards call spectra_next until the audit is complete."""
        return hub.start(path, depth, lenses, diff)

    if single:
        @tool("next", "Get the assignment", RECORDS)
        def next_single() -> str:
            """Your assignment: the files to read, the leads to settle, and how to look. Call this first."""
            return hub.desk().next()
    else:
        @tool("next", "Get the next assignment", RECORDS)
        def next_open(
            worker: Annotated[str, Field(description="A name for you when several agents share this audit")] = "main",
        ) -> str:
            """The next piece of the audit: files to read, leads to settle, how to look. Repeat until it says complete."""
            return hub.desk().next(worker)

    @tool("more", "Get the rest of a long reply", READ_ONLY)
    def more(ticket: Annotated[str, Field(description='The ticket named at the end of the cut reply, e.g. "p1"')]) -> str:
        """The next part of a reply that was too long for one message."""
        text = hub.pager.more(ticket)
        if not text:
            raise Refusal(f"There is nothing left under ticket {ticket!r}.")
        return text

    @tool("read", "Read audited files", READ_ONLY)
    def read(
        targets: Annotated[list[str], Field(
            description='Paths, optionally with lines: ["src/app.py", "src/db.py:40-120"]. Ask for several at once.')],
        unit: Annotated[str, Field(description=_UNIT)] = "",
    ) -> str:
        """File contents with line numbers. Counts as audited only what you open here."""
        return hub.desk().read(targets, unit)

    @tool("search", "Search the code", READ_ONLY)
    def search(
        pattern: Annotated[str, Field(description="Regular expression, matched line by line")],
        glob: Annotated[str, Field(description="Limit to paths such as src/**/*.ts")] = "",
        limit: Annotated[int, Field(description="Most lines to return", ge=1, le=200)] = 60,
    ) -> str:
        """Find lines in the whole project, for example every route or every use of a guard."""
        return hub.desk().search(pattern, glob, limit)

    @tool("trace", "Trace a function", READ_ONLY)
    def trace(
        name: Annotated[str, Field(description="Function, method or variable, e.g. get_user or UserService.save")],
        file: Annotated[str, Field(description="File of the definition you mean, when there are several")] = "",
    ) -> str:
        """Where something is defined, what it calls, and every place that uses it. Use it to follow data."""
        return hub.desk().trace(name, file)

    @tool("files", "List audited files", READ_ONLY)
    def files(
        glob: Annotated[str, Field(description="Limit to paths such as src/** or *.sql")] = "",
        page: Annotated[int, Field(ge=1)] = 1,
    ) -> str:
        """The files in scope with their line counts."""
        return hub.desk().files(glob, page)

    @tool("report", "Report defects", RECORDS, ("defects", "The confirmed defects, each on its own"))
    def report(
        title: Annotated[str, Field(description="What is wrong and where, in plain words")],
        lens: Annotated[str, Field(description="Lens id")],
        cwe: Annotated[str, Field(description="e.g. CWE-89")],
        file: str,
        line: Annotated[int, Field(description="Line of the defect", ge=1)],
        code: Annotated[str, Field(description="The offending lines, copied exactly")],
        description: Annotated[str, Field(description="How the code behaves and why that is wrong")],
        scenario: Annotated[str, Field(description="How it goes wrong: who does what, with which input or timing")],
        impact: Annotated[str, Field(description="What they gain or what breaks")],
        fix: Annotated[str, Field(description="The change to make, specific to this code")],
        trace: Annotated[list[str], Field(
            description="Steps from input to effect, each `path:line - note`. Required for injection-like defects.",
        )] = [],  # noqa: B006
        cvss: Annotated[str, Field(description="CVSS 3.1 vector, AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")] = "",
        severity: Annotated[Literal["", "critical", "high", "medium", "low", "info"], Field(
            description="Only when there is no attacker and so no CVSS vector")] = "",
        confidence: Literal["high", "medium", "low"] = "medium",
        end_line: Annotated[int, Field(ge=0)] = 0,
        candidate: Annotated[str, Field(description="Id of the static candidate this confirms, if any")] = "",
        besides: Annotated[str, Field(description="Id of a finding at the same lines that is a different defect")] = "",
        unit: Annotated[str, Field(description=_UNIT)] = "",
    ) -> str:
        """Record confirmed defects, several in one call. Quotes, lines and traces are checked against the code."""
        return hub.desk().report(title, lens, cwe, file, line, code, description, scenario, impact, fix, trace, cvss,
                                 severity, confidence, end_line, candidate, besides, unit)

    @tool("dismiss", "Dismiss candidates", RECORDS, ("candidates", "The candidates that are harmless, each with its reason"))
    def dismiss(
        candidate: Annotated[str, Field(description="Candidate id, e.g. S4")],
        reason: Annotated[str, Field(description="What makes it harmless, with file and line")],
    ) -> str:
        """Close static candidates that are not real defects, several in one call."""
        return hub.desk().dismiss(candidate, reason)

    @tool("verdict", "Give second opinions", RECORDS, ("verdicts", "One verdict for each finding"))
    def verdict(
        finding: Annotated[str, Field(description="Finding id, e.g. F3")],
        verdict: Literal["confirmed", "refuted", "uncertain"],
        reason: Annotated[str, Field(description="What you followed and what decides it")],
        evidence: Annotated[list[str], Field(description="Lines you read, each `path:line - what it shows`")],
        cvss: Annotated[str, Field(description="Corrected CVSS 3.1 vector, if the reported one is off")] = "",
        severity: Annotated[Literal["", "critical", "high", "medium", "low", "info"], Field(
            description="Corrected severity of a finding that has no vector")] = "",
        same_as: Annotated[str, Field(description="Id of another finding with the same cause, if this one repeats it")] = "",
    ) -> str:
        """Decide whether reported findings hold after trying to refute them, several in one call."""
        return hub.desk().verdict(finding, verdict, reason, evidence, cvss, severity, same_as)

    @tool("summary", "Write the summary", RECORDS)
    def summary(
        overview: Annotated[str, Field(description="3 to 6 sentences on the state of the project")],
        priorities: Annotated[list[str], Field(description="What to do first, in order, with finding ids")],
        chains: Annotated[list[str], Field(description="Findings that combine, with ids in order")] = [],  # noqa: B006
        strengths: Annotated[list[str], Field(description="Controls seen working, with file")] = [],  # noqa: B006
    ) -> str:
        """Store the text that opens the report."""
        return hub.desk().summary(overview, priorities, chains, strengths)

    @tool("done", "Finish the assignment", RECORDS)
    def done(
        notes: Annotated[str, Field(description="One or two sentences on what you checked and what was sound")] = "",
        entry_points: Annotated[list[str], Field(
            description="Only if your assignment lists entry points. For each: `path:line - who can call it, what stops misuse`",
        )] = [],  # noqa: B006
        unit: Annotated[str, Field(description=_UNIT)] = "",
    ) -> str:
        """Close your assignment. Refused while files are unread, candidates undecided or entry points unaccounted for."""
        if single and (ticket := hub.pager.waiting("assignment")):
            raise Refusal(f'You have not seen your whole assignment. Call spectra_more with ticket "{ticket}" first.')
        return hub.desk().done(unit, notes, entry_points)

    @tool("findings", "List findings", READ_ONLY)
    def findings(
        severity: Annotated[Literal["", "critical", "high", "medium", "low"], Field(description="Lowest severity")] = "",
        status: Literal["", "open", "confirmed", "uncertain", "refuted"] = "",
        finding: Annotated[str, Field(description="An id such as F3, for one finding in full")] = "",
        page: Annotated[int, Field(ge=1)] = 1,
    ) -> str:
        """Findings of the open or most recent audit, most urgent first."""
        return hub.desk().findings(severity, status, finding, page)

    @tool("scan", "Scan without reviewing", RECORDS)
    def scan(
        path: Annotated[str, Field(description="Project folder. Default: the current one.")] = ".",
        diff: Annotated[str, Field(description="Only what changed since this git ref")] = "",
    ) -> str:
        """Run the static scan alone: data flow, secrets, dependencies, configuration. Takes seconds."""
        return hub.scan(path, diff)

    @tool("skill", "Read an audit lens", READ_ONLY)
    def skill(
        lens: Annotated[str, Field(description="Lens id. Empty lists them.")] = "",
        languages: Annotated[list[str], Field(description="e.g. python, typescript")] = [],  # noqa: B006
    ) -> str:
        """How to audit for one class of defect, to review a single file or change yourself."""
        known = skills.lenses()
        if not lens:
            return "\n".join(f"{item.id}: {item.summary}" for item in known.values())
        if lens not in known:
            raise Refusal(f"Unknown lens {lens!r}. Choose from: {', '.join(known)}.")
        return known[lens].render(languages)

    @tool("status", "Show progress", READ_ONLY)
    def status() -> str:
        """How far the open audit is."""
        return hub.desk().status()

    if not single:
        @server.prompt(name="audit", title="Audit this project", description="Run a full Spectra audit")
        def audit(depth: str = "standard") -> str:
            return (f'Audit this project with Spectra. Call spectra_start with depth "{depth}", then keep calling '
                    "spectra_next and carry out each assignment until the audit is complete.")

        @server.prompt(name="review", title="Review my changes", description="Audit what changed since a branch")
        def review(base: str = "main") -> str:
            return (f'Audit my changes with Spectra. Call spectra_start with diff "{base}", then keep calling '
                    "spectra_next and carry out each assignment until the audit is complete.")
    return server


def serve(run: str = "", unit: str = "", agent: str = "", limit: int = REPLY_LIMIT) -> None:
    """Run the server on standard input and output until the client leaves.

    ``run`` is the path of a run database; with it the server is one session of
    that run. Without, it is the interactive server for the current folder.
    """
    cwd = Path(os.getcwd())
    if not run:
        build(Hub(cwd, agent=agent, limit=limit)).run()
        return
    if not Path(run).is_file():
        raise SystemExit(f"There is no run at {run}.")
    store = Store(Path(run))
    record = store.unit(unit)
    if record is None:
        raise SystemExit(f"Unit {unit} does not exist in {run}.")
    desk = Desk(Path(store.get("root")), store, unit_id=record.id, agent=agent)
    build(Hub(cwd, desk, limit=limit), record.kind).run()
