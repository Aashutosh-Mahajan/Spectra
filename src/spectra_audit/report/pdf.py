"""The report as PDF: the document of :mod:`spectra_audit.report.document`, printed by a browser that is already installed."""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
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
    from spectra_audit.report import document

    program = need()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="spectra-pdf-", ignore_cleanup_errors=True) as folder:
        until = time.monotonic() + seconds
        printed = _print(program, Path(folder), document.render(report), seconds)
        # Page numbers are known only after printing, so the contents get them in a second round.
        if (pages := starts(printed.read_bytes())) and (left := until - time.monotonic()) > 1:
            with contextlib.suppress(PdfError):
                printed = _print(program, Path(folder), document.render(report, pages), left)
        shutil.copyfile(printed, target)
    return target


def _print(program: str, folder: Path, text: str, seconds: float) -> Path:
    """Let the browser print one page of HTML, without a window."""
    page, printed = folder / "report.html", Path(tempfile.mkdtemp(dir=folder), "report.pdf")
    page.write_text(text, "utf-8")
    command = [program, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
               "--disable-extensions", "--disable-background-networking", f"--user-data-dir={folder / 'profile'}",
               "--no-pdf-header-footer", "--generate-pdf-document-outline", f"--print-to-pdf={printed}", page.as_uri()]
    try:
        subprocess.run(command, capture_output=True, timeout=seconds, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PdfError(f"{Path(program).name} could not print the report ({type(exc).__name__}).") from None
    if not printed.is_file() or printed.stat().st_size < 1000:
        raise PdfError(f"{Path(program).name} did not produce a PDF. Open the HTML report and print it instead.")
    return printed


def starts(data: bytes) -> dict[str, int]:
    """The page each named place of a PDF is on, as far as it can be read. Empty when this browser writes it differently."""
    order: list[bytes] = []
    tree = rb"(?<!\d)(\d+) 0 obj\s*<<(?=[^>]{0,80}/Type\s*/Pages)(.*?)>>\s*endobj"
    trees = {m[1]: m[2] for m in re.finditer(tree, data, re.DOTALL)}

    def walk(number: bytes, depth: int) -> None:
        if number not in trees or depth > 20:
            order.append(number)
            return
        kids = re.search(rb"/Kids\s*\[(.*?)\]", trees[number], re.DOTALL)
        for kid in re.findall(rb"(\d+) 0 R", kids[1]) if kids else []:
            walk(kid, depth + 1)

    for root in [n for n, body in trees.items() if b"/Parent" not in body][:1]:
        walk(root, 0)
    at = {number: index for index, number in enumerate(order, 1)}
    return {m[1].decode(): at[m[2]] for m in re.finditer(rb"/([\w-]+)\s*\[\s*(\d+) 0 R\s*/XYZ", data) if m[2] in at}
