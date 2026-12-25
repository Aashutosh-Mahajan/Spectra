"""The run database: the single record of what an audit did.

Several processes write at once (each agent session has its own MCP server),
so everything lives in one SQLite file in WAL mode. The progress board, the
reports read from here, which is why progress is what agents actually opened
rather than what they say they opened.

Records are kept in your own ``~/.spectra``, not in the project: a repository
could otherwise ship a finished audit that found nothing.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from spectra_audit.core.config import user_dir
from spectra_audit.core.models import FileInfo, Finding, Unit

OUTPUT_DIR = ".spectra"
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS units (
    id TEXT PRIMARY KEY, seq INTEGER, kind TEXT, status TEXT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY, seq INTEGER, state TEXT DEFAULT 'live', status TEXT, source TEXT, unit TEXT,
    fingerprint TEXT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS coverage (unit TEXT, path TEXT, first INTEGER, last INTEGER);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL, unit TEXT, kind TEXT, text TEXT);
CREATE TABLE IF NOT EXISTS symbols (name TEXT, owner TEXT, file TEXT, start INTEGER, stop INTEGER);
CREATE INDEX IF NOT EXISTS symbols_name ON symbols (name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS symbols_file ON symbols (file);
CREATE INDEX IF NOT EXISTS coverage_path ON coverage (path);
CREATE INDEX IF NOT EXISTS findings_print ON findings (fingerprint);
"""


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def overlap(ranges: list[tuple[int, int]], start: int, end: int) -> int:
    """How many lines of ``start..end`` the (merged) ranges include."""
    return sum(max(0, min(end, b) - max(start, a) + 1) for a, b in ranges)


class Store:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._local = threading.local()
        self._open: list[sqlite3.Connection] = []
        self._guard = threading.Lock()
        with self._tx() as db:
            db.executescript(SCHEMA)

    # -- connections ------------------------------------------------------

    def _db(self) -> sqlite3.Connection:
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(self.path, timeout=20, isolation_level=None, check_same_thread=False)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            self._local.db = db
            with self._guard:
                self._open.append(db)
        return db

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        db = self._db()
        if db.in_transaction:  # nested use joins the outer transaction
            yield db
            return
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        if db.in_transaction:
            db.execute("COMMIT")

    def transaction(self):
        """Several changes that other processes see all at once, or not at all."""
        return self._tx()

    def close(self) -> None:
        with self._guard:
            for db in self._open:
                db.close()
            self._open.clear()
        self._local = threading.local()

    # -- run metadata -----------------------------------------------------

    def set(self, key: str, value: Any) -> None:
        with self._tx() as db:
            db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, json.dumps(value)))

    def get(self, key: str, default: Any = None) -> Any:
        row = self._db().execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def _next(self, db: sqlite3.Connection, counter: str) -> int:
        row = db.execute("SELECT value FROM meta WHERE key = ?", ("seq:" + counter,)).fetchone()
        value = (json.loads(row[0]) if row else 0) + 1
        db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", ("seq:" + counter, json.dumps(value)))
        return value

    # -- files ------------------------------------------------------------

    def put_files(self, files: Iterable[FileInfo]) -> None:
        rows = [
            (f.path, json.dumps([f.size, f.lines, f.lang, f.sha, f.kind, f.risk, f.signals])) for f in files
        ]
        with self._tx() as db:
            db.executemany("INSERT OR REPLACE INTO files VALUES (?, ?)", rows)

    def files(self) -> dict[str, FileInfo]:
        out = {}
        for path, data in self._db().execute("SELECT path, data FROM files ORDER BY path"):
            size, lines, lang, sha, kind, risk, signals = json.loads(data)
            out[path] = FileInfo(path, size, lines, lang, sha, kind, risk, signals)
        return out

    def file(self, path: str) -> FileInfo | None:
        row = self._db().execute("SELECT path, data FROM files WHERE path = ?", (path,)).fetchone()
        return FileInfo(row[0], *json.loads(row[1])) if row else None

    # -- symbols ----------------------------------------------------------

    def put_symbols(self, rows: Iterable[tuple[str, str, str, int, int]]) -> None:
        """Rows are (name, owner, file, start, end)."""
        with self._tx() as db:
            db.executemany("INSERT INTO symbols VALUES (?, ?, ?, ?, ?)", rows)

    def symbols(self, name: str = "", file: str = "") -> list[tuple[str, str, str, int, int]]:
        query, args = "SELECT name, owner, file, start, stop FROM symbols WHERE 1=1", []
        if name:
            query, args = query + " AND name = ? COLLATE NOCASE", [*args, name]
        if file:
            query, args = query + " AND file = ?", [*args, file]
        return list(self._db().execute(query + " ORDER BY file, start", args))

    def symbol_names(self) -> set[str]:
        return {row[0] for row in self._db().execute("SELECT DISTINCT name FROM symbols")}

    # -- units ------------------------------------------------------------

    def add_unit(self, unit: Unit) -> Unit:
        with self._tx() as db:
            if not unit.id:
                prefix = {"hunt": "H", "verify": "V", "synthesize": "R"}[unit.kind]
                unit.id = f"{prefix}{self._next(db, 'unit:' + unit.kind)}"
            db.execute(
                "INSERT OR REPLACE INTO units VALUES (?, ?, ?, ?, ?)",
                (unit.id, self._next(db, "unit"), unit.kind, unit.status, json.dumps(unit.to_dict())),
            )
        return unit

    def unit(self, unit_id: str) -> Unit | None:
        row = self._db().execute("SELECT data FROM units WHERE id = ?", (unit_id,)).fetchone()
        return Unit.from_dict(json.loads(row[0])) if row else None

    def units(self, kind: str = "", status: str = "") -> list[Unit]:
        query, args = "SELECT data FROM units WHERE 1=1", []
        if kind:
            query, args = query + " AND kind = ?", [*args, kind]
        if status:
            query, args = query + " AND status = ?", [*args, status]
        return [Unit.from_dict(json.loads(r[0])) for r in self._db().execute(query + " ORDER BY seq", args)]

    def update_unit(self, unit_id: str, **changes: Any) -> Unit:
        with self._tx() as db:
            row = db.execute("SELECT data FROM units WHERE id = ?", (unit_id,)).fetchone()
            if row is None:
                raise KeyError(unit_id)
            unit = Unit.from_dict({**json.loads(row[0]), **changes})
            db.execute(
                "UPDATE units SET status = ?, data = ? WHERE id = ?",
                (unit.status, json.dumps(unit.to_dict()), unit_id),
            )
        return unit

    def restart(self, unit_id: str) -> None:
        """Begin a new attempt at a unit: what an earlier session opened or was asked counts for that session only."""
        with self._tx() as db:
            db.execute("UPDATE coverage SET unit = 'earlier:' || unit WHERE unit = ?", (unit_id,))
            db.execute("DELETE FROM meta WHERE key IN (?, ?)", (f"refused:{unit_id}", f"cut:{unit_id}"))
            self.update_unit(unit_id, answers={})

    def lease(self, session: str, stale_after: float = 1800) -> Unit | None:
        """Hand the next piece of work to ``session``. Safe across processes.

        A session that already holds a unit gets the same one back. Work held
        by a session that went quiet is given out again.
        """
        now = time.time()
        with self._tx() as db:
            heard = {unit: at for unit, (at, _, _) in self.last_events().items()}
            units = [Unit.from_dict(json.loads(r[0])) for r in db.execute("SELECT data FROM units ORDER BY seq")]
            for unit in units:
                if unit.status == "running" and unit.session == session:
                    return unit
            active_kind = next(
                (k for k in ("hunt", "verify", "synthesize")
                 if any(u.kind == k and u.status in ("pending", "running") for u in units)), None,
            )
            for unit in units:
                quiet = now - max(unit.started, heard.get(unit.id, 0.0)) > stale_after
                free = unit.status == "pending" or (unit.status == "running" and quiet)
                if unit.kind == active_kind and free:
                    self.restart(unit.id)
                    unit.answers = {}
                    unit.status, unit.session, unit.started = "running", session, now
                    unit.attempts += 1
                    db.execute(
                        "UPDATE units SET status = 'running', data = ? WHERE id = ?",
                        (json.dumps(unit.to_dict()), unit.id),
                    )
                    return unit
        return None

    # -- findings ---------------------------------------------------------

    def add_finding(self, finding: Finding) -> Finding:
        with self._tx() as db:
            if not finding.id:
                prefix = "S" if finding.source == "static" else "F"
                finding.id = f"{prefix}{self._next(db, 'finding:' + prefix)}"
            db.execute(
                "INSERT OR REPLACE INTO findings VALUES (?, ?, 'live', ?, ?, ?, ?, ?)",
                (
                    finding.id, self._next(db, "finding"), finding.status, finding.source, finding.unit,
                    finding.fingerprint, json.dumps(finding.to_dict()),
                ),
            )
        return finding

    def bump(self, key: str) -> int:
        """Count something, safely across processes. Returns the new count."""
        with self._tx() as db:
            return self._next(db, key)

    def add_findings(self, findings: Iterable[Finding]) -> list[Finding]:
        with self._tx():
            return [self.add_finding(f) for f in findings]

    def finding(self, finding_id: str) -> Finding | None:
        row = self._db().execute(
            "SELECT data FROM findings WHERE id = ? COLLATE NOCASE", (finding_id,)
        ).fetchone()
        return Finding.from_dict(json.loads(row[0])) if row else None

    def findings(self, source: str = "", status: str = "", unit: str = "", state: str = "live") -> list[Finding]:
        query, args = "SELECT data FROM findings WHERE state = ?", [state]
        for column, value in (("source", source), ("status", status), ("unit", unit)):
            if value:
                query, args = f"{query} AND {column} = ?", [*args, value]
        return [Finding.from_dict(json.loads(r[0])) for r in self._db().execute(query + " ORDER BY seq", args)]

    def update_finding(self, finding_id: str, *, state: str = "", **changes: Any) -> Finding:
        with self._tx() as db:
            row = db.execute("SELECT state, data FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if row is None:
                raise KeyError(finding_id)
            finding = Finding.from_dict({**json.loads(row[1]), **changes})
            db.execute(
                "UPDATE findings SET state = ?, status = ?, fingerprint = ?, data = ? WHERE id = ?",
                (state or row[0], finding.status, finding.fingerprint, json.dumps(finding.to_dict()), finding_id),
            )
        return finding

    # -- coverage and events ----------------------------------------------

    def cover(self, unit: str, path: str, first: int, last: int) -> None:
        with self._tx() as db:
            db.execute("INSERT INTO coverage VALUES (?, ?, ?, ?)", (unit, path, first, last))

    def coverage(self, unit: str = "") -> dict[str, list[tuple[int, int]]]:
        """Merged line ranges that were actually served to an agent, per file."""
        query, args = "SELECT path, first, last FROM coverage", []
        if unit:
            query, args = query + " WHERE unit = ?", [unit]
        seen: dict[str, list[tuple[int, int]]] = {}
        for path, first, last in self._db().execute(query, args):
            seen.setdefault(path, []).append((first, last))
        return {path: merge_ranges(ranges) for path, ranges in seen.items()}

    def coverage_by_unit(self) -> dict[str, dict[str, list[tuple[int, int]]]]:
        seen: dict[str, dict[str, list[tuple[int, int]]]] = {}
        for unit, path, first, last in self._db().execute("SELECT unit, path, first, last FROM coverage"):
            seen.setdefault(unit, {}).setdefault(path, []).append((first, last))
        return {u: {p: merge_ranges(r) for p, r in files.items()} for u, files in seen.items()}

    def event(self, unit: str, kind: str, text: str) -> None:
        with self._tx() as db:
            db.execute("INSERT INTO events (at, unit, kind, text) VALUES (?, ?, ?, ?)", (time.time(), unit, kind, text))

    def events(self, after: int = 0, limit: int = 500) -> list[tuple[int, float, str, str, str]]:
        return list(self._db().execute(
            "SELECT id, at, unit, kind, text FROM events WHERE id > ? ORDER BY id LIMIT ?", (after, limit)
        ))

    def last_events(self) -> dict[str, tuple[float, str, str]]:
        """The newest event of each unit: (time, kind, text)."""
        rows = self._db().execute(
            "SELECT unit, at, kind, text FROM events WHERE id IN (SELECT MAX(id) FROM events GROUP BY unit)"
        )
        return {unit: (at, kind, text) for unit, at, kind, text in rows}


# -- folders --------------------------------------------------------------

def project_dir(root: Path) -> Path:
    """Where Spectra keeps its records of one project."""
    real = root.resolve()
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", real.name).strip(".-")[:40] or "project"
    key = hashlib.sha256(os.path.normcase(real).encode()).hexdigest()[:12]
    return user_dir() / "projects" / f"{name}-{key}"


def output_dir(root: Path) -> Path:
    """``.spectra`` in the project, for reports, with a .gitignore that hides all of it."""
    folder = root / OUTPUT_DIR
    real = root.resolve() / OUTPUT_DIR
    if os.path.lexists(folder) and os.path.normcase(folder.resolve()) != os.path.normcase(real):
        raise OSError(f"{folder} leads to another place, so nothing is written there.")
    folder.mkdir(exist_ok=True)
    ignore = folder / ".gitignore"
    if not ignore.exists():
        ignore.write_text("# Created by Spectra. Reports are local; nothing here belongs in git.\n*\n", "utf-8")
    return folder


def new_run(root: Path) -> tuple[str, Path]:
    now = datetime.now()  # with milliseconds, since runs are sorted by name
    run_id = f"{now:%Y%m%d-%H%M%S}-{now.microsecond // 1000:03x}{secrets.token_hex(1)}"
    folder = project_dir(root) / "runs" / run_id
    folder.mkdir(parents=True)
    return run_id, folder


def runs(root: Path) -> list[Path]:
    """Run folders, newest first."""
    base = project_dir(root) / "runs"
    if not base.is_dir():
        return []
    return sorted((p for p in base.iterdir() if (p / "run.db").is_file()), key=lambda p: p.name, reverse=True)


def open_run(root: Path, run_id: str = "") -> tuple[str, Store] | None:
    """Open one run, or the newest when ``run_id`` is empty."""
    for folder in runs(root):
        if not run_id or folder.name.startswith(run_id):
            return folder.name, Store(folder / "run.db")
    return None


def prune(root: Path, keep: int = 20) -> int:
    """Delete the oldest run records beyond ``keep``. Reports live elsewhere and stay."""
    removed = 0
    for folder in runs(root)[keep:]:
        shutil.rmtree(folder, ignore_errors=True)
        removed += 1
    return removed
