"""Results of finished sessions, kept so that the same question is not paid for twice.

An entry is used again only if everything that led to it is unchanged: the
files it was asked about, every other file the session opened, the skills, the
agent and the model. Entries live in your own folder, never in the project,
which could otherwise ship "nothing found" for its worst file.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from spectra_audit import __version__, skills
from spectra_audit.audit import judge, stages
from spectra_audit.core.config import user_dir
from spectra_audit.core.inventory import read_text
from spectra_audit.core.models import FileInfo, Finding, Unit
from spectra_audit.core.store import Store

KEEP_DAYS = 30
_VERDICT = ("status", "verdict", "verified_by", "confidence", "severity", "score", "cvss", "same_as")


def folder() -> Path:
    return user_dir() / "cache"


def _load(kind: str, key: str, files: dict[str, FileInfo]) -> dict[str, Any] | None:
    path = folder() / kind / f"{key}.json"
    try:
        data = json.loads(path.read_text("utf-8"))
        same = all(name in files and files[name].sha == sha for name, sha in data["read"].items())
    except (OSError, ValueError, KeyError, AttributeError):
        return None
    if not same:
        return None
    try:
        os.utime(path)  # entries in use stay
    except OSError:
        pass
    return data


def _save(kind: str, key: str, data: dict[str, Any]) -> None:
    path = folder() / kind / f"{key}.json"
    draft = path.with_suffix(f".{os.getpid()}.{time.monotonic_ns()}")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        draft.write_text(json.dumps(data), "utf-8")
        os.replace(draft, path)
    except OSError:
        draft.unlink(missing_ok=True)  # a cache that cannot be written only costs time


def prune(days: float = KEEP_DAYS) -> int:
    """Delete entries nobody used for a while."""
    removed = 0
    for path in folder().glob("*/*"):
        try:
            if time.time() - path.stat().st_mtime > days * 86400:
                path.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def _opened(store: Store, unit: Unit, files: dict[str, FileInfo]) -> dict[str, str] | None:
    """The files a session opened, or ``None`` when one of them was edited after the scan and so is not what is recorded."""
    paths = [path for path in store.coverage(unit.id) if path in files]
    return None if set(paths).intersection(store.get("edited", [])) else {path: files[path].sha for path in paths}


# -- hunts ----------------------------------------------------------------

def save_hunt(store: Store, unit: Unit) -> None:
    """Remember what a session found, dismissed and read."""
    files = store.files()
    if (read := _opened(store, unit, files)) is None:
        return
    also = [f for i in unit.also if (f := store.finding(i)) and f.unit != unit.id]  # recorded by another session first
    found = [replace(f, id="", unit="", suppressed="", earlier=False).to_dict()
             for f in [*store.findings(source="agent", unit=unit.id), *also]]
    dismissed = [
        [f.fingerprint, f.verdict, f.verified_by] for i in unit.candidates
        if (f := store.finding(i)) and f.status == "refuted"
    ]
    _save("hunt", unit.key, {
        "read": read, "coverage": store.coverage(unit.id), "findings": found, "dismissed": dismissed,
        "note": unit.note, "answers": unit.answers,
    })


def load_hunt(store: Store, unit: Unit) -> bool:
    """Put the remembered result of this very unit into the run."""
    data = _load("hunt", unit.key, store.files())
    if data is None:
        return False
    with store.transaction():
        leads = {f.fingerprint: f for f in store.findings(source="static")}
        for item in data["findings"]:
            finding = Finding.from_dict({**item, "unit": unit.id})
            lead = leads.get(finding.fingerprint)
            stages.place_with(store, finding, read_text(Path(store.get("root")) / finding.file).split("\n"), lead)
            if lead:
                store.update_finding(lead.id, state="merged")
            store.add_finding(finding)
        for fingerprint, verdict, by in data["dismissed"]:
            if fingerprint in leads:
                store.update_finding(leads[fingerprint].id, status="refuted", verdict=verdict, verified_by=by)
        for path, ranges in data["coverage"].items():
            for first, last in ranges:
                store.cover(unit.id, path, first, last)
        store.update_unit(unit.id, status="cached", note=data["note"], answers=data["answers"], finished=time.time())
        store.event(unit.id, "cached", unit.title)
    return True


# -- second opinions ------------------------------------------------------

def _change_key(store: Store) -> str:
    data = [store.get(key) for key in ("changed", "deleted", "taken")]
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def _verdict_key(finding: Finding, who: str, change: str) -> str:
    basis = [
        __version__, who, change, skills.role("verifier"), finding.fingerprint, finding.title, finding.code, finding.severity,
        finding.cvss, finding.description, finding.scenario, finding.lead, *(f"{s.file}:{s.line}" for s in finding.trace),
    ]
    return hashlib.sha256("\x1f".join(basis).encode()).hexdigest()[:32]


def save_verdicts(store: Store, unit: Unit, asked: dict[str, Finding], who: str) -> None:
    """Remember the verdicts of a session. ``asked`` holds the findings as they were before it."""
    if (read := _opened(store, unit, store.files())) is None:
        return
    change = _change_key(store)
    for finding_id, before in asked.items():
        after = store.finding(finding_id)
        if after is not None and after.status != "open":
            _save("verdict", _verdict_key(before, who, change), {"read": read, **{k: getattr(after, k) for k in _VERDICT}})


def load_verdicts(store: Store, unit: Unit, who: str) -> Unit:
    """Apply remembered verdicts and return the unit with the findings that still need one."""
    files = store.files()
    change = _change_key(store)
    left = []
    with store.transaction():
        for finding_id in unit.findings:
            finding = store.finding(finding_id)
            if finding and finding.status != "open":
                continue  # settled a moment ago, together with the finding it repeats
            data = _load("verdict", _verdict_key(finding, who, change), files) if finding else None
            if data is None:
                left.append(finding_id)
            else:
                finding = store.update_finding(finding_id, **{k: data[k] for k in _VERDICT})
                same = [f for f in store.findings() if f.counts and f.id != finding.id and f.fingerprint == finding.same_as]
                if finding.same_as and (twin := next(iter(same), None)):
                    judge.fold(store, finding, twin)
        if len(left) == len(unit.findings):
            return unit
        if left:
            return store.update_unit(unit.id, findings=left)
        store.event(unit.id, "cached", unit.title)
        return store.update_unit(unit.id, status="cached", finished=time.time())
