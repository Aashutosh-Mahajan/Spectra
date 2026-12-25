"""Accepting a finding: inline comments and the baseline file."""

from __future__ import annotations

import json
import re
from pathlib import Path

from spectra_audit.core.config import ConfigError
from spectra_audit.core.models import Finding

BASELINE_FILE = "spectra.baseline.json"

_INLINE = re.compile(r"spectra:\s*ignore(?:\[([^\]]*)\])?[\s:—–-]*(.*)", re.IGNORECASE)
_TAIL = re.compile(r"\s*(?:\*/|-->|--%>|%>|\}\})\s*$")


def inline_reason(lines: list[str], line: int, finding: Finding) -> str:
    """The reason given by ``spectra: ignore[id] reason`` on the line or the one above it."""
    for index in (line - 1, line - 2):
        if not 0 <= index < len(lines):
            continue
        match = _INLINE.search(lines[index])
        if not match:
            continue
        if index == line - 2 and not re.match(r"\s*(#|//|/\*|\*|--|<!--|;|%|\{#|<%#)", lines[index]):
            continue  # a trailing comment only covers its own line
        names = [n.strip().lower() for n in (match.group(1) or "").split(",") if n.strip()]
        known = {finding.rule.lower(), finding.cwe.lower(), finding.lens.lower(), "all", "*"}
        if not names or known.intersection(names):
            return _TAIL.sub("", match.group(2)[:500]).strip() or "ignored inline"
    return ""


def reason(finding: Finding, lines: list[str], baseline: list[dict]) -> str:
    """Why the project accepts this finding, or an empty string."""
    accepted = inline_reason(lines, finding.line, finding) if finding.line and not finding.package else ""
    return accepted or ("baseline" if in_baseline(finding, baseline) else "")


def load_baseline(root: Path) -> list[dict]:
    file = root / BASELINE_FILE
    if not file.is_file():
        return []
    try:
        data = json.loads(file.read_text("utf-8"))
    except (ValueError, RecursionError, OSError) as exc:
        raise ConfigError(f"{BASELINE_FILE} is damaged: {exc}. Recreate it with `spectra baseline`.") from None
    entries = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise ConfigError(f"{BASELINE_FILE} is damaged: it has no list of findings. Recreate it with `spectra baseline`.")
    return entries


def save_baseline(root: Path, findings: list[Finding], keep: list[dict] = ()) -> tuple[Path, int]:
    """Write these findings, and the older entries to ``keep``. Returns the file and how many entries it has."""
    file = root / BASELINE_FILE
    known = {str(e["fingerprint"]): e for e in keep if e.get("fingerprint")}
    known |= {
        f.fingerprint: {
            "fingerprint": f.fingerprint, "file": f.file, "rule": f.rule or f.lens, "cwe": f.cwe, "symbol": f.symbol,
            "severity": f.severity, "title": f.title,
        }
        for f in findings
    }
    entries = sorted(known.values(), key=lambda e: (str(e.get("file", "")), str(e["fingerprint"])))
    body = {
        "about": "Findings accepted as known. Spectra reports them as suppressed. Update with `spectra baseline`.",
        "findings": entries,
    }
    file.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n", "utf-8", newline="\n")
    return file, len(entries)


def in_baseline(finding: Finding, baseline: list[dict]) -> bool:
    """Exact fingerprint first; then same file, weakness and function.

    Agents word the same defect differently from run to run and may cite a
    neighbouring line, so the looser match only applies to agent findings that
    sit in a named function and that the scan has no identity for.
    """
    for entry in baseline:
        if entry.get("fingerprint") == finding.fingerprint:
            return True
    if finding.source != "agent" or finding.rule or not finding.symbol or not finding.cwe:
        return False
    return any(
        e.get("file") == finding.file and e.get("symbol") == finding.symbol and e.get("cwe") == finding.cwe
        for e in baseline
    )
