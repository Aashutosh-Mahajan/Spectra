"""Printing results: a finished audit, a list of findings, one finding in full."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

from spectra_audit.audit.run import Halt
from spectra_audit.cli.look import BAD, GOOD, SEVERITY, WARN, Look, safe, short, spoken
from spectra_audit.core.models import Finding
from spectra_audit.core.text import clean, plural
from spectra_audit.report.markdown import gaps, opinion, raised, status
from spectra_audit.report.markdown import gate as reason
from spectra_audit.report.model import Report

_ADVICE = {
    "login": "Start it once and sign in, then run the same command again.",
    "limit": "Run the same command again later: finished sessions are not repeated.",
    "model": "`spectra models` lists the ones it offers.",
    "missing": "`spectra agents` lists what is installed.",
    "crash": "`spectra doctor` checks the setup.",
    "busy": "Run the same command again later: finished sessions are not repeated. Fewer at once (`--jobs 1`) also helps.",
    "stopped": "Run the same command to go on: finished sessions are not repeated.",
}


def place(path: Path) -> Text:
    """A path as short as it can be while still working from here, clickable where the terminal allows it."""
    try:
        text = str(path.resolve().relative_to(Path.cwd()))
    except ValueError:
        text = str(path)
    return Text.assemble((text, f"link {path.resolve().as_uri()}"))


def findings(look: Look, items: Iterable[Finding], limit: int = 0) -> Table:
    """Severity, id and title, with the place and the standing below."""
    items = list(items)
    table = Table.grid(padding=(0, 2, 0, 0))
    table.add_column(no_wrap=True)
    table.add_column(no_wrap=True, style="dim")
    table.add_column(ratio=1, overflow="fold")
    for item in items[:limit or None]:
        body = Text(safe(item.title))
        body.append(f"\n{safe(item.location)}  {look.g.dot}  {status(item)}", style="dim")
        table.add_row(look.severity(item.severity), item.id, body)
    return table


def finding(look: Look, report: Report, item: Finding) -> RenderableType:
    """Everything known about one finding."""
    head = Text.assemble((f"{item.id}  ", "dim"), (safe(item.title), "bold"))
    facts = Text.assemble(look.severity(item.severity, 0), f" {item.score:.1f}" if item.cvss else "")
    for fact in (raised(item), item.location, item.cwe, status(item), item.suppressed and f"accepted: {item.suppressed}"):
        if fact:
            facts.append(f"  {look.g.dot}  ", style="dim").append(safe(fact))
    parts: list[RenderableType] = [head, facts]
    if item.description:
        parts += [Text(), Text(clean(item.description))]
    if item.code:
        parts += [Text(), code(look, item)]
    if len(item.trace) > 1:
        steps = Table.grid(padding=(0, 2, 0, 0))
        steps.add_column(justify="right", style="dim")
        steps.add_column(no_wrap=False, overflow="fold")
        for number, step in enumerate(item.trace, 1):
            line = report.source.get((step.file, step.line), "")
            row = Text.assemble(safe(f"{step.file}:{step.line}"), (f"  {safe(step.note)}", "dim"))
            if line:
                row.append("\n" + safe(line, 150))
            steps.add_row(str(number), row)
        parts += [Text(), Text("Path", style="bold"), steps]
    for label, value in (("What happens", item.scenario), ("Impact", item.impact), ("Fix", item.fix),
                         (opinion(item), item.verdict)):
        if value:
            parts += [Text(), Text(label, style="bold"), Text(clean(value))]
    if item.duplicates:
        parts += [Text(), Text("Also at", style="bold"), Text(", ".join(safe(d) for d in item.duplicates[:12]))]
    if item.references:
        parts += [Text(), Text("\n".join(safe(r) for r in item.references[:6]), style="dim")]
    return Group(*parts)


def code(look: Look, item: Finding) -> Table:
    table = Table.grid(padding=(0, 1, 0, 0))
    table.add_column(justify="right", style="dim", no_wrap=True)
    table.add_column(no_wrap=True)
    table.add_column(no_wrap=True, overflow="ellipsis")
    for offset, line in enumerate(clean(item.code).expandtabs(4).split("\n")[:14]):
        number = item.line + offset
        table.add_row(str(number), Text(look.g.edge, style=SEVERITY.get(item.severity, "")), Text(line))
    return table


def result(look: Look, report: Report, files: list[Path], halt: Halt | None = None, gate: bool = False) -> None:
    """The end of an audit or a scan."""
    who = report.agent + (f" ({report.model})" if report.model else "") if report.reviewed else "static scan"
    facts = ("project", report.name), ("by", who), ("took", spoken(report.seconds))
    if not look.live or not look.banner(*facts, below=12):
        look.head(report.name, who, right=spoken(report.seconds))
    if halt:
        look.put(Text(f"{report.ended} {_ADVICE.get(halt.reason, '')}", style=WARN))
        look.gap()
    if report.summary.get("overview"):
        look.put(Text(clean(report.summary["overview"])))
        look.gap()
    if report.findings:
        room = 12 if report.reviewed else 15
        look.put(findings(look, report.findings, room))
        if len(report.findings) > room:
            look.put(Text(f"and {len(report.findings) - room} more. `spectra findings` lists them all.", style="dim"))
        look.gap()
    if report.summary.get("priorities"):
        look.put(Text("What to do first", style="bold"))
        steps = Table.grid(padding=(0, 2, 0, 0))
        for number, text in enumerate(report.summary["priorities"], 1):
            steps.add_row(Text(str(number), style="dim"), Text(safe(text)))
        look.put(steps)
        look.gap()
    look.put(look.facts(_facts(look, report, files, gate)))
    look.gap()


def _facts(look: Look, report: Report, files: list[Path], gate: bool) -> list[tuple[str, RenderableType | str]]:
    rows: list[tuple[str, RenderableType | str]] = [("Findings", look.totals(report.counts))]
    if not report.reviewed and report.findings:
        rows.append(("", Text("Leads from the static scan. No agent has reviewed them.", style="dim")))
    accepted = len(report.suppressed)
    if report.refuted or accepted:
        parts = [plural(len(report.refuted), "lead") + " examined and dismissed"] if report.refuted else []
        parts += [f"{plural(accepted, 'finding')} accepted by the project"] if accepted else []
        rows.append(("", Text(", ".join(parts), style="dim")))
    if report.reviewed:
        share = report.lines_read / report.lines_in_scope if report.lines_in_scope else 0
        sessions = int(report.usage.get("sessions", 0))
        text = f"{share:.0%} of {report.lines_in_scope:,} planned lines were opened"
        reused = sum(u.status == "cached" for u in report.units)
        if sessions or reused:
            text += f" in {plural(sessions, 'session')}" + (f", {reused} reused from an earlier audit" if reused else "")
        rows.append(("Coverage", text))
        if report.entries:
            said = sum(bool(e.said) for e in report.entries)
            rows.append(("", Text(f"{said} of {plural(len(report.entries), 'entry point')} accounted for")))
    missing = [gap for gap in gaps(report) if gap != report.ended]
    rows += [("" if report.reviewed or index else "Notes", Text(safe(gap), style="dim")) for index, gap in enumerate(missing[:4])]
    usage = report.usage
    if usage.get("input_tokens"):
        cached = usage.get("cached_tokens", 0) / usage["input_tokens"]
        text = f"{short(usage['input_tokens'])} tokens in" + (f" ({cached:.0%} from cache)" if cached else "") \
            + f", {short(usage.get('output_tokens', 0))} out"
        if usage.get("cost_usd"):
            text += f", ${usage['cost_usd']:.2f} at API prices"
        rows.append(("Usage", text))
    if gate and report.gate.threshold != "never":
        verdict = Text(f"{look.g.ok} passed", style=GOOD) if report.gate.passed else Text(f"{look.g.bad} failed", style=BAD)
        verdict.append(f"  {reason(report)}", style="dim")
        rows.append(("Gate", verdict))
    for index, path in enumerate(files):
        rows.append(("" if index else "Reports", place(path)))
    return rows
