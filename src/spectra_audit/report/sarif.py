"""The report as SARIF 2.1.0, for GitHub code scanning and other tools.

GitHub takes the severity from the rule, not from the result, so a rule whose
findings differ in severity is listed once per severity.
"""

from __future__ import annotations

import json
from urllib.parse import quote

from spectra_audit.core.models import Finding
from spectra_audit.core.text import clean, one_line
from spectra_audit.engine.scan import catalog
from spectra_audit.report.markdown import raised
from spectra_audit.report.model import Report

URL = "https://github.com/Aashutosh-Mahajan/Spectra"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0}
LIMIT = 5000  # GitHub shows no more than this per upload


def _uri(path: str) -> dict:
    return {"uri": quote(path), "uriBaseId": "%SRCROOT%"}


def _place(path: str, line: int, end: int = 0, snippet: str = "") -> dict:
    """A place in a file. ``path`` starts at the root of the repository."""
    region: dict = {"startLine": max(1, line)}
    if end > line:
        region["endLine"] = end
    if snippet:
        region["snippet"] = {"text": clean(snippet)}
    return {"physicalLocation": {"artifactLocation": _uri(path), "region": region}}


def _security(finding: Finding) -> bool:
    return bool(finding.cvss) or finding.lens not in ("reliability", "data", "logic")


def render(report: Report) -> str:
    known = {entry.id: entry for entry in catalog()}
    folder = report.git.get("prefix", "")  # not empty when only a part of the repository was audited
    rules: dict[str, dict] = {}
    index: dict[str, int] = {}
    results = []
    for finding in report.findings[:LIMIT]:
        base = finding.rule or f"{finding.lens}/{(finding.cwe or 'defect').lower()}"
        entry = known.get(finding.rule)
        usual = entry.severity if entry else finding.severity
        rule_id = base if finding.severity == usual else f"{base}/{finding.severity}"
        if rule_id not in rules:
            tags = [finding.lens]
            properties: dict = {"tags": tags, "precision": {"high": "high", "medium": "medium"}.get(finding.confidence, "low")}
            if _security(finding):
                tags.append("security")
                score = max(finding.score, 7.0 if raised(finding) else 0) or SCORE[finding.severity]  # high starts at 7
                properties["security-severity"] = f"{score:.1f}"
            if finding.cwe:
                tags.append(f"external/cwe/{finding.cwe.lower()}")
            title = entry.title if entry else one_line(finding.title, 120)
            index[rule_id] = len(rules)
            rules[rule_id] = {
                "id": rule_id, "name": "".join(w.capitalize() for w in base.replace("/", "-").split("-")),
                "shortDescription": {"text": title}, "fullDescription": {"text": one_line(entry.why, 900) if entry else title},
                "help": {"text": entry.fix if entry else one_line(finding.fix, 900) or "See the result."},
                "helpUri": URL, "defaultConfiguration": {"level": LEVEL[finding.severity]}, "properties": properties,
            }
        text = [finding.title.rstrip(".") + ".", finding.description]
        for label, value in (("Scenario", finding.scenario), ("Impact", finding.impact), ("Fix", finding.fix)):
            if value:
                text.append(f"{label}: {value}")
        result = {
            "ruleId": rule_id, "ruleIndex": index[rule_id], "level": LEVEL[finding.severity],
            "message": {"text": clean("\n\n".join(t for t in text if t))[:9000]},
            "locations": [_place(folder + finding.file, finding.line, finding.end_line, finding.code)],
            "partialFingerprints": {"primaryLocationLineHash": f"{finding.fingerprint}:1"},
            "properties": {"id": finding.id, "severity": finding.severity, "status": finding.status,
                           "confidence": finding.confidence, "source": finding.source,
                           **({"olderCode": True} if finding.earlier else {})},
        }
        if len(finding.trace) > 1:
            result["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {**_place(folder + s.file, s.line), "message": {"text": clean(s.note) or "step"}}}
                for s in finding.trace
            ]}]}]
        results.append(result)
    run = {
        "tool": {"driver": {"name": "Spectra", "semanticVersion": report.version, "informationUri": URL,
                            "rules": list(rules.values())}},
        "automationDetails": {"id": "spectra/"},
        "invocations": [{"executionSuccessful": report.complete}],
        "columnKind": "utf16CodeUnits",
        "results": results,
    }
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]},
                      indent=1, ensure_ascii=False) + "\n"
