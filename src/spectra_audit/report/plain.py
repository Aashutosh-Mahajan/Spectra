"""The report as JSON, for scripts."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from spectra_audit.report.model import Report


def as_dict(report: Report) -> dict:
    return {
        "schema": 1,
        "tool": {"name": "Spectra", "version": report.version},
        "run": {
            "id": report.run_id, "project": report.name, "complete": report.complete, "depth": report.depth,
            "started": datetime.fromtimestamp(report.started, UTC).isoformat(timespec="seconds"),
            "seconds": round(report.seconds, 1), "agent": report.agent, "model": report.model,
            "verifier": report.verifier, "diff": report.diff, "git": report.git,
        },
        "counts": report.counts,
        "gate": {"passed": report.gate.passed, "fail_on": report.gate.threshold,
                 "blocking": [f.id for f in report.gate.blocking]},
        "summary": report.summary,
        "findings": [f.to_dict() for f in report.findings],
        "suppressed": [f.to_dict() for f in report.suppressed],
        "refuted": [f.to_dict() for f in report.refuted],
        "entry_points": [{"file": e.file, "line": e.line, "code": e.code, "assessment": e.said, "findings": e.findings}
                         for e in report.entries],
        "coverage": {
            "lines_in_scope": report.lines_in_scope, "lines_read": report.lines_read,
            "files_in_scope": report.files_in_scope, "files_read": report.files_read,
            "lenses": [{"id": c.id, "planned": c.planned, "read": c.read, "findings": c.findings} for c in report.lenses],
            "left_out": report.left_out, "skipped": report.skipped, "protected_files": report.protected,
        },
        "packages": report.packages, "notes": report.notes, "usage": report.usage,
    }


def render(report: Report) -> str:
    return json.dumps(as_dict(report), indent=2, ensure_ascii=False) + "\n"
