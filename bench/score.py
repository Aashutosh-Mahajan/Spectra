"""Score a Spectra JSON report or a plain review using the same declared locations and weakness classes."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from fixtures import LEVELS, OPEN, PROJECTS, deployed, locked

SERIOUS = {"high", "critical"}
# Common alternate classifications. Location alone is insufficient evidence of a match.
FAMILIES = [
    {"CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"},
    {"CWE-22", "CWE-23", "CWE-36", "CWE-73"},
    {"CWE-362", "CWE-367"},
    {"CWE-259", "CWE-321", "CWE-522", "CWE-798"},
    {"CWE-77", "CWE-78"},
]


def fits(finding: dict, case: dict) -> bool:
    pair = {finding.get("cwe"), case["cwe"]}
    if len(pair) > 1 and not any(pair <= group for group in FAMILIES):
        return False
    places = [finding, *finding.get("trace", [])]
    return any(
        spot["file"].replace("\\", "/").removeprefix("./") == case["file"]
        and case["start"] <= spot["line"] <= case["end"]
        for spot in places
    )


def at(finding: dict, case: dict) -> bool:
    """The reported line itself, not a step of its trace, lies in the declared lines."""
    path = finding["file"].replace("\\", "/").removeprefix("./")
    return path == case["file"] and case["start"] <= finding["line"] <= case["end"]


def score(report: dict, key: dict, scenario: str = "base") -> dict:
    change = key["changes"][scenario]["case"] if scenario != "base" else None
    cases = key["cases"] if scenario == "base" else ([change] if change else [])
    defects = [c for c in cases if c["kind"] == "defect"]
    serious = {c["id"] for c in defects if c["severity"] in SERIOUS}
    hits, unmatched, duplicates, near = {}, [], [], {}
    for index, finding in enumerate(report["findings"], 1):
        if finding.get("suppressed") or finding.get("status") == "refuted" or (scenario != "base" and finding.get("earlier")):
            continue
        label = finding.get("id", str(index))
        matches = [case for case in cases if fits(finding, case)]
        if len(matches) != 1:  # ambiguous attributions require separate inspection
            unmatched.append(label)
            spots = [case for case in cases if at(finding, case)]
            if not matches and len(spots) == 1 and spots[0]["kind"] == "defect":
                near.setdefault(spots[0]["id"], label)
            continue
        code = matches[0]["id"]
        if code in hits:
            duplicates.append(label)
        else:
            hits[code] = finding

    near = {code: label for code, label in near.items() if code not in hits}
    found = [c for c in defects if c["id"] in hits]
    alarms = [c["id"] for c in cases if c["kind"] == "control" and c["id"] in hits]
    differences = [LEVELS.index(hits[c["id"]]["severity"]) - LEVELS.index(c["severity"]) for c in found]
    usage = report.get("usage", {})
    tokens = None
    if report.get("method") == "scan":
        tokens = 0
    elif "input_tokens" in usage and "output_tokens" in usage:
        tokens = usage["input_tokens"] + usage["output_tokens"]
    run = report.get("run", {})
    seconds = run.get("seconds")
    gate = report.get("gate", {})
    result = {
        "complete": run.get("complete"), "serious_found": len(serious & hits.keys()), "serious_total": len(serious),
        "rated_serious": sum(hits[i]["severity"] in SERIOUS for i in serious & hits.keys()),
        "found": len(found), "other_class": near, "found_by_place": len(found) + len(near),
        "serious_by_place": len(serious & (hits.keys() | near.keys())), "total": len(defects),
        "false_alarms": len(alarms), "controls": len(cases) - len(defects),
        "too_low": sum(d < 0 for d in differences), "too_high": sum(d > 0 for d in differences),
        "unmatched": unmatched, "duplicates": duplicates, "tokens": tokens,
        "minutes": round(seconds / 60, 4) if seconds is not None else None,
        "sessions": usage.get("sessions"), "gate_passed": gate.get("passed"),
        "missed": [c["id"] for c in defects if c["id"] not in hits],
        "matched": {code: hit.get("id") for code, hit in hits.items()},
    }
    if scenario != "base":
        result["correct_decision"] = bool(run.get("complete") and (
            (change and found and gate.get("passed") is False
             and hits[change["id"]].get("id") in gate.get("blocking", []))
            or (not change and gate.get("passed") is True)
        ))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", choices=PROJECTS)
    parser.add_argument("report", type=Path)
    parser.add_argument("--scenario", choices=("base", "risk", "routine"), default="base")
    parser.add_argument("--phase", choices=("start", "tune", "final"), default="tune")
    args = parser.parse_args()
    _, key = deployed(*locked(args.project, args.phase))
    report = json.loads(args.report.read_text("utf-8"))
    result = score(report, key, args.scenario)
    if args.project not in OPEN:
        for field in ("matched", "missed", "duplicates", "unmatched", "other_class"):
            result[field] = len(result[field])
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
