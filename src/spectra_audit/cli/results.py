"""``findings``, ``report``, ``runs`` and ``baseline``."""

from __future__ import annotations

import json
from contextlib import closing
from datetime import datetime
from pathlib import Path

import click
from rich.table import Table
from rich.text import Text

from spectra_audit.cli.common import (
    FILE,
    FORMATS,
    STOPPED,
    Problem,
    check_targets,
    command,
    export,
    last_report,
    last_run,
    project,
    project_root,
    unasked,
    which_run,
)
from spectra_audit.cli.look import WARN, Look
from spectra_audit.core.models import SEVERITIES, sev_rank
from spectra_audit.core.text import plural


@command()
@click.argument("finding", required=False)
@which_run
@click.option("--severity", type=click.Choice(SEVERITIES), metavar="SEVERITY", help="This severity and above.")
@click.option("--all", "everything", is_flag=True, help="Also the dismissed and accepted ones.")
@click.option("--json", "as_json", is_flag=True, help="Print JSON.")
@project
@click.pass_obj
def findings(
    look: Look, finding: str | None, run_id: str, severity: str | None, everything: bool, as_json: bool, path: Path,
) -> None:
    """List findings, or show one in full.

    `spectra findings` lists the last run. `spectra findings F3` explains one finding: the code, the path, the impact, the fix.
    """
    from spectra_audit.cli import show

    report = last_report(project_root(path), run_id)
    items = report.findings + (report.refuted + report.suppressed if everything or finding else [])
    if finding:
        items = [f for f in items if f.id.lower() == finding.lower()]
        if not items:
            raise Problem(f"There is no finding {finding} in this run. `spectra findings --all` lists them.")
    if severity:
        items = [f for f in items if sev_rank(f.severity) >= sev_rank(severity)]
    if as_json:
        click.echo(json.dumps([f.to_dict() for f in items], indent=2, ensure_ascii=False))
    elif finding:
        look.gap()
        look.put(show.finding(look, report, items[0]))
        look.gap()
    else:
        look.head(report.name, report.run_id)
        look.put(show.findings(look, items) if items else "No findings.")
        look.gap()


@command()
@which_run
@click.option("--output", "-o", "targets", metavar="FILE", multiple=True, type=FILE,
              help="Write it here. The ending picks the format: .md .html .json .sarif .pdf. Repeatable.")
@click.option("--format", "kind", type=click.Choice(FORMATS[:4]), metavar="FORMAT",
              help="Print it to standard output: md, html, json or sarif.")
@project
@click.pass_obj
def report(look: Look, run_id: str, targets: tuple[Path, ...], kind: str | None, path: Path) -> None:
    """Open the last report and save it as PDF, or write it in another format."""
    from spectra_audit import report as reports
    from spectra_audit.cli import show
    from spectra_audit.report import pdf

    root = project_root(path)
    check_targets(targets)
    if targets or kind:
        export(last_report(root, run_id), targets, kind)
        look = look.aside() if kind else look
        for target in targets:
            look.tell(True, "Wrote", show.place(target))
        return
    with closing(last_run(root, run_id)) as store:
        page = reports.write(root, store, ("html",))["html"]
        shared, problem = pdf.beside(reports.load(store, store.path.parent.name), page.parent)
    look.put(show.place(page))
    if shared:
        look.put(show.place(shared))
    else:
        look.tell(False, "No PDF", problem)
    if look.live:
        click.launch(page.resolve().as_uri())


@command()
@project
@click.pass_obj
def runs(look: Look, path: Path) -> None:
    """Earlier runs of this project."""
    from spectra_audit.core.store import Store
    from spectra_audit.core.store import runs as recorded
    from spectra_audit.report import load

    root = project_root(path)
    folders = recorded(root)
    if not folders:
        raise Problem("This project was not audited yet. Run `spectra` or `spectra scan` first.")
    look.head(root.name, plural(len(folders), "run"))
    table = Table.grid(padding=(0, 3, 0, 0))
    for folder in folders:
        with closing(Store(folder / "run.db")) as store:
            item = load(store, folder.name)
        who = f"{item.agent} ({item.model})" if item.model else item.agent
        table.add_row(folder.name, Text(f"{datetime.fromtimestamp(item.started):%d %b %Y, %H:%M}", style="dim"),
                      who if item.reviewed else "static scan", look.totals(item.counts),
                      Text("" if item.complete else "not finished", style=WARN))
    look.put(table)
    look.gap()


@command()
@which_run
@click.option("--prune", is_flag=True, help="Also drop accepted entries that this run no longer found.")
@unasked
@project
@click.pass_obj
def baseline(look: Look, run_id: str, prune: bool, yes: bool, path: Path) -> int:
    """Accept the current findings as known.

    Adds the open findings of the last run to spectra.baseline.json, and the leads that an agent examined and dismissed. Commit
    the file, and builds only fail on what is new. Remove an entry to hear about it again.
    """
    from spectra_audit.cli.pick import confirm
    from spectra_audit.core import suppress
    from spectra_audit.core.models import Finding

    root = project_root(path)
    item = last_report(root, run_id)
    again = [f for f in item.suppressed if f.suppressed == "baseline"]
    dismissed = [f for f in item.refuted if f.source == "static"]
    old = suppress.load_baseline(root)
    with closing(last_run(root, item.run_id)) as store:
        settings = store.get("config", {})
        if prune and (item.diff or any(settings.get(key) for key in ("only", "exclude", "lenses"))):
            raise Problem("Cannot prune the baseline after a partial run. Run a full 'spectra scan' first.")
        # Listed under another one or not at all, and on their own again once the others are accepted.
        beyond = [Finding.from_dict(f) for f in store.get("unlisted", [])]
        silent = [f for f in [*store.findings(state="merged"), *beyond] if f.suppressed in ("", "baseline")]
    accepted = [*silent, *item.findings, *again, *dismissed]
    if len(accepted) == len(silent) and not (prune and old):
        raise Problem("The last run has nothing to accept.")
    look.head(item.name, item.run_id)
    rows = [("Accepts", look.totals(item.counts))]
    if more := sum(not f.suppressed for f in beyond):
        rows.append(("", Text(f"{more} more in files with too many to list", style="dim")))
    if dismissed:
        rows.append(("", Text(f"{plural(len(dismissed), 'lead')} that an agent dismissed", style="dim")))
    if old:
        gone = len({e.get("fingerprint") for e in old} - {f.fingerprint for f in accepted})
        rows.append(("Before", Text(f"{plural(len(old), 'entry', 'entries')}, {gone} not found by this run"
                                    + (" and dropped" if prune and gone else ""), style="dim")))
    look.put(look.facts(rows))
    look.gap()
    serious = item.counts["critical"] + item.counts["high"]
    if serious:
        look.note(f"{plural(serious, 'finding')} of these {'is' if serious == 1 else 'are'} high or critical. "
                  "Builds will no longer fail on them.")
    if not yes and not confirm(look, f"Write {suppress.BASELINE_FILE}?", default=not serious):
        return STOPPED
    file, size = suppress.save_baseline(root, accepted, [] if prune else old)
    look.tell(True, file.name, plural(size, "entry", "entries"))
    look.gap()
    return 0


COMMANDS = (findings, report, runs, baseline)
