"""Run an offline baseline plus session estimates. Never launches a coding agent."""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import tempfile
import time
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from fixtures import OPEN, PROJECTS, deployed, locked, stage, variant
from score import score

from spectra_audit.audit import stages
from spectra_audit.cli.app import cli
from spectra_audit.core import git
from spectra_audit.core.config import Config


def apply_change(folder: Path, sources: dict, change: dict) -> str:
    """Save a Git tree as a comparison point without making a commit, then apply the edit."""
    def run(*args: str) -> str:
        return subprocess.check_output(
            git.command("-c", "core.autocrlf=false", *args), cwd=folder, env=git.environment(),
        ).decode().strip()

    run("init", "-q")
    run("add", "-f", ".")
    tree = run("write-tree")
    for path, text in variant(sources, change).items():
        if text != sources[path]:
            (folder / path).write_text(text, encoding="utf-8", newline="\n")
    return tree


def measure(name: str, phase: str, scenario: str, output: Path | None) -> dict:
    sources, key = deployed(*locked(name, phase))
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        folder = Path(tmp) / "app"
        stage(folder, sources)
        stack.enter_context(patch.dict(os.environ, {"SPECTRA_HOME": str(Path(tmp) / "settings")}))
        raw = Path(tmp) / "report.json"
        args = ["scan", str(folder), "--offline", "--output", str(raw)]
        if scenario != "base":
            tree = apply_change(folder, sources, key["changes"][scenario])
            stack.enter_context(patch.object(git, "merge_base", return_value=tree))
            args += ["--diff", "base"]

        scanned = []
        scan_project = stages.scan_project

        def capture(*args, **kwargs):
            result = scan_project(*args, **kwargs)
            scanned.append(result)
            return result

        stream = io.StringIO()
        with patch.object(stages, "scan_project", capture), redirect_stdout(stream):
            start = time.monotonic()
            exit_code = cli.main(args=args, standalone_mode=False, prog_name="spectra", windows_expand_args=False)
            elapsed = time.monotonic() - start
        if exit_code != 0:
            raise RuntimeError(f"Offline scan ended with {exit_code}")
        report = json.loads(raw.read_text(encoding="utf-8"))
        report["method"] = "scan"
        report["run"]["seconds"] = elapsed
        report["usage"]["sessions"] = 0
        result = score(report, key, scenario)
        inventory = scanned[0].inventory.files
        result["input_files"] = len(sources)
        result["inventoried_files"] = len(inventory)
        result["inventoried_lines"] = sum(f.lines for f in inventory.values())
        result["notes"] = len(report["notes"])
        result["hunt_sessions"] = {}
        result["planned_files"] = {}
        for depth in ("quick", "standard"):
            units, _ = scanned[0].outlook(Config(offline=True, depth=depth, jobs=1))
            result["hunt_sessions"][depth] = len(units)
            result["planned_files"][depth] = len({t.path for u in units for t in u.targets})
        if output:
            output.mkdir(parents=True, exist_ok=True)
            with (output / f"{name}-{scenario}.json").open("x", encoding="utf-8") as file:
                json.dump(report, file, ensure_ascii=False, indent=2)
        if name not in OPEN:
            for field in ("matched", "missed", "duplicates", "unmatched", "other_class"):
                result[field] = len(result[field])
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", choices=PROJECTS)
    parser.add_argument("--phase", default="tune", choices=("start", "tune", "final"))
    parser.add_argument("--output", type=Path, help="New raw reports outside the project")
    args = parser.parse_args()
    if args.output and (args.project not in OPEN or args.output.resolve().is_relative_to(Path(__file__).resolve().parents[1])):
        parser.error("Raw reports are for open projects only and must be outside the repository")
    print(json.dumps({s: measure(args.project, args.phase, s, args.output) for s in ("base", "risk", "routine")}, indent=2))


if __name__ == "__main__":
    main()
