"""Reports: Markdown, HTML, JSON, SARIF and PDF."""

from __future__ import annotations

from pathlib import Path

from spectra_audit.core.store import Store, output_dir, project_dir
from spectra_audit.report.model import Report, load

FORMATS = ("md", "html", "json", "sarif", "pdf")


def render(report: Report, kind: str) -> str:
    """One report as text. ``pdf`` is made from the HTML by :mod:`spectra_audit.report.pdf`."""
    from spectra_audit.report import html, markdown, plain, sarif

    return {"md": markdown.render, "html": html.render, "json": plain.render, "sarif": sarif.render}[kind](report)


def write(root: Path, store: Store, kinds: tuple[str, ...] = ("md", "html", "json", "sarif")) -> dict[str, Path]:
    """Write the reports of a run into ``.spectra/reports/<run>/`` and return their paths.

    A project folder that cannot be written to is no reason to lose a report,
    so it then goes beside the run record in ``~/.spectra``.
    """
    run_id = store.path.parent.name
    try:
        folder = output_dir(root) / "reports" / run_id
        folder.mkdir(parents=True, exist_ok=True)
    except OSError:
        folder = project_dir(root) / "reports" / run_id
        folder.mkdir(parents=True, exist_ok=True)
    report = load(store, run_id)
    files = {}
    for kind in kinds:
        files[kind] = folder / f"report.{kind}"
        files[kind].write_text(render(report, kind), "utf-8", newline="\n")
    return files


__all__ = ["FORMATS", "Report", "load", "render", "write"]
