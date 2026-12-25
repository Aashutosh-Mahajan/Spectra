"""Validate the blind fixtures, fingerprint their inputs and stage an answer-free working copy."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OPEN = ("harbor", "relay")
SEALED = ("grove", "quay")
PROJECTS = OPEN + SEALED
MANIFEST = ROOT / "manifest.json"
LEVELS = ("info", "low", "medium", "high", "critical")


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def inputs(name: str) -> tuple[dict[str, str], dict]:
    require(name in PROJECTS, "Unknown fixture")
    base = ROOT / "projects" / name
    sources = {}
    for path in sorted(base.rglob("*")):
        require(not path.is_symlink(), "Link in fixture")
        if path.is_file():
            relative = path.relative_to(base)
            require(not {".git", ".spectra", "__pycache__"}.intersection(relative.parts), "Run state in fixture")
            require(path.suffix != ".key", "Key inside fixture")
            sources[relative.as_posix()] = path.read_text(encoding="utf-8")
    key = json.loads((ROOT / "keys" / f"{name}.key").read_text(encoding="utf-8"))
    return sources, key


def fingerprint(data: object) -> str:
    # Canonical text and JSON keep the lock valid across LF and CRLF checkouts.
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def variant(sources: dict[str, str], change: dict) -> dict[str, str]:
    copy = sources.copy()
    require(bool(change["edits"]), "Empty change")
    for edit in change["edits"]:
        path = edit["file"]
        before, after = edit["before"], edit["after"]
        require(path in copy and bool(before) and copy[path].count(before) == 1 and before != after, "Ambiguous edit")
        copy[path] = copy[path].replace(before, after, 1)
    require(copy != sources, "No change")
    return copy


def validate(sources: dict[str, str], key: dict) -> dict:
    def check(case: dict, files: dict[str, str]) -> None:
        for span in [case, *case.get("related", [])]:
            text = files.get(span["file"], "")
            require(1 <= span["start"] <= span["end"] <= len(text.splitlines()), "Invalid span")
        require(bool(re.fullmatch(r"CWE-\d+", case["cwe"])), "Missing CWE")
        require(bool(case["why"].strip()), "Missing rationale")
        require(case["kind"] in ("defect", "control"), "Unknown case type")
        allowed = LEVELS if case["kind"] == "defect" else ("none",)
        require(case["severity"] in allowed, "Unexpected severity")

    cases = key["cases"]
    defects = [c for c in cases if c["kind"] == "defect"]
    require(len(defects) == 10 and len(cases) == 20, "Expected ten defects and ten controls")
    require(len({c["id"] for c in cases}) == len(cases), "Duplicate case ID")
    for case in cases:
        check(case, sources)
    across = sum(any(s["file"] != c["file"] for s in c.get("related", [])) for c in defects)
    require(across >= 4, "Too few cross-file cases")
    risk, routine = (key["changes"][k] for k in ("risk", "routine"))
    changed = variant(sources, risk)
    new = risk["case"]
    check(new, changed)
    require(new["kind"] == "defect" and new["id"] not in {c["id"] for c in cases}, "Expected a separate PR defect")
    require(changed[new["file"]] == sources[new["file"]], "Expected impact in an unchanged file")
    require(routine["case"] is None, "Unexpected change to controls")
    variant(sources, routine)
    lines = sum(len(v.splitlines()) for v in sources.values())
    require(1000 <= lines <= 3000, "Fixture size outside the agreed range")
    return {"lines": lines, "files": len(sources), "defects": len(defects), "controls": 10, "cross_file": across,
            "inputs_sha256": fingerprint([sources, key])}


def locked(name: str, phase: str) -> tuple[dict[str, str], dict]:
    require(phase in ("start", "tune", "final"), "Unknown measurement phase")
    require(name not in SEALED or phase != "tune", "Sealed fixtures cannot be used for tuning")
    sources, key = inputs(name)
    require(validate(sources, key) == json.loads(MANIFEST.read_text("utf-8"))[name], "Fixture differs from lock")
    return sources, key


def _workflow(path: str, text: str) -> str:
    """Where a disabled workflow example lives in a real repository. Every other path stays as it is."""
    found = re.fullmatch(r"(?:.*/)?([^/]+\.ya?ml)\.example", path)
    is_workflow = found and re.search(r"(?m)^on:", text) and re.search(r"(?m)^jobs:", text)
    return f".github/workflows/{found[1]}" if is_workflow else path


def deployed(sources: dict[str, str], key: dict) -> tuple[dict[str, str], dict]:
    """The project and its answers with each workflow in the place where CI, and so a reviewer, would find it."""
    names = {path: _workflow(path, text) for path, text in sources.items()}
    require(len(set(names.values())) == len(names), "Two workflows with one name")

    def moved(value: object) -> object:
        if isinstance(value, dict):
            return {k: names.get(v, v) if k == "file" else moved(v) for k, v in value.items()}
        return [moved(v) for v in value] if isinstance(value, list) else value

    return {names[path]: text for path, text in sources.items()}, moved(key)


def stage(folder: Path, sources: dict[str, str]) -> None:
    """Only copy the listed sources. Keep keys, measurement files and run state outside the project."""
    folder.mkdir(exist_ok=False)
    for relative, text in sources.items():
        path = folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--freeze", action="store_true", help="Create the initial immutable manifest")
    args = parser.parse_args()
    results = {name: validate(*inputs(name)) for name in PROJECTS}
    if args.freeze:
        with MANIFEST.open("x", encoding="utf-8", newline="\n") as out:
            json.dump(results, out, indent=2)
            out.write("\n")
    else:
        require(results == json.loads(MANIFEST.read_text("utf-8")), "Fixture lock mismatch")
    for name, stats in results.items():
        print(name, stats["files"], "files,", stats["lines"], "lines,", stats["cross_file"], "cross-file defects")


if __name__ == "__main__":
    main()
