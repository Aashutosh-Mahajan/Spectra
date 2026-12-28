"""The report as PDF, printed from the HTML by a browser that is already installed."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from spectra_audit.core import programs
from spectra_audit.report.model import Report

_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge", "microsoft-edge",
          "brave-browser")


class PdfError(RuntimeError):
    """No PDF could be made. The message says what to do instead."""


def browser() -> str:
    """Path of a Chromium-based browser, or an empty string."""
    if chosen := os.environ.get("SPECTRA_BROWSER"):
        return "" if chosen.lower() == "none" else chosen
    places: list[Path] = []
    if sys.platform == "win32":
        for base in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            if folder := os.environ.get(base):
                places += [Path(folder, "Google/Chrome/Application/chrome.exe"),
                           Path(folder, "Microsoft/Edge/Application/msedge.exe")]
    elif sys.platform == "darwin":
        places += [Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                   Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
                   Path("/Applications/Chromium.app/Contents/MacOS/Chromium")]
    found = next((str(p) for p in places if p.is_file()), "")
    return found or next((path for name in _NAMES if (path := programs.which(name))), "")


def need() -> str:
    """The browser, or an error that says how to get one."""
    if not (program := browser()):
        raise PdfError("A PDF needs Chrome, Edge or Chromium. Install one, set SPECTRA_BROWSER to its path, or print the "
                       "HTML report from any browser.")
    return program


def file_name(report: Report) -> str:
    """A name that still says what it is when the file is sent to somebody."""
    name = re.sub(r"[^\w.-]+", "-", report.name).strip("-._")[:60] or "project"
    return f"{name}-audit-{datetime.fromtimestamp(report.started):%Y-%m-%d}.pdf"


def beside(report: Report, folder: Path) -> tuple[Path | None, str]:
    """The PDF that goes with the other reports, or why there is none. An audit never fails because of it."""
    try:
        return write(report, folder / file_name(report), 40), ""
    except (PdfError, OSError) as exc:
        return None, str(exc)


def write(report: Report, target: Path, seconds: int = 90) -> Path:
    """Print the report to ``target``."""
    from spectra_audit.report import html

    program = need()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="spectra-pdf-", ignore_cleanup_errors=True) as folder:
        page = Path(folder, "report.html")
        page.write_text(html.render(report, expanded=True), "utf-8")
        printed = Path(folder, "report.pdf")
        command = [program, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                   "--disable-extensions", "--disable-background-networking", f"--user-data-dir={Path(folder, 'profile')}",
                   "--no-pdf-header-footer", f"--print-to-pdf={printed}", page.as_uri()]
        try:
            subprocess.run(command, capture_output=True, timeout=seconds, check=False, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PdfError(f"{Path(program).name} could not print the report ({type(exc).__name__}).") from None
        if not printed.is_file() or printed.stat().st_size < 1000:
            raise PdfError(f"{Path(program).name} did not produce a PDF. Open the HTML report and print it instead.")
        shutil.copyfile(printed, target)
    return target
