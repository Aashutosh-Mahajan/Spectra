"""Search index for the bay's laminated identification cards."""

import sqlite3
from threading import RLock

CARDS = [
    ("egret", "Little egret", "bird", "Look for yellow feet."),
    ("tern", "Common tern", "bird", "Watch for a forked tail."),
    ("sandpiper", "Common sandpiper", "bird", "Bobs while walking."),
    ("prawn", "Rockpool prawn", "crustacean", "Transparent body."),
    ("green-crab", "Shore crab", "crustacean", "Five teeth beside each eye."),
    ("hermit", "Hermit crab", "crustacean", "Borrows a shell."),
    ("blenny", "Shanny", "fish", "Resting on shallow ledges."),
    ("goby", "Black goby", "fish", "Dark patch near dorsal fin."),
    ("mussel", "Blue mussel", "mollusc", "Clusters on pier piles."),
    ("limpet", "Common limpet", "mollusc", "Low conical shell."),
]


class FieldGuide:
    def __init__(self):
        self.lock = RLock()
        self.index = sqlite3.connect(":memory:", check_same_thread=False)
        self.index.row_factory = sqlite3.Row
        with self.index:
            self.index.execute(
                """CREATE TABLE cards (
                    code TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    family TEXT NOT NULL,
                    clue TEXT NOT NULL
                )"""
            )
            self.index.executemany(
                "INSERT INTO cards VALUES (?, ?, ?, ?)", CARDS
            )
        self.index.execute("PRAGMA query_only = ON")

    def close(self):
        with self.lock:
            self.index.close()

    def _matches(self, statement, values=()):
        with self.lock:
            rows = self.index.execute(statement, values).fetchall()
        return [dict(row) for row in rows]

    def by_code(self, code):
        matches = self._matches(
            "SELECT * FROM cards WHERE code = ?", (code,)
        )
        return matches[0] if matches else None

    def by_family(self, family):
        statement = (
            "SELECT code, name, clue FROM cards "
            f"WHERE family = '{family}' ORDER BY name"
        )
        return self._matches(statement)

    def browse(self, sort):
        column = {"alphabet": "name", "category": "family"}.get(sort, "name")
        return self._matches(
            f"SELECT code, name, family FROM cards ORDER BY {column}, code"
        )

    def suggest(self, prefix):
        return self._matches(
            "SELECT name, code FROM cards "
            "WHERE instr(lower(name), lower(?)) = 1 ORDER BY name LIMIT 6",
            (prefix,),
        )
