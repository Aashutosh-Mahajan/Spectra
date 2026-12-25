"""The unchanged code that a change can break.

A check that is taken out of a helper opens a hole where the helper is used, and a
route that loses its guard opens one in what it calls. Both are found by name: what
uses the functions that were edited or deleted, and what the edited lines refer to.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from spectra_audit.core import git
from spectra_audit.core.inventory import CODE_LANGS, Inventory, read_text
from spectra_audit.core.models import Target
from spectra_audit.core.text import one_line
from spectra_audit.engine.scan import Symbol

LONG = 400         # lines; of a longer file only the functions that matter are read
MARGIN = 12        # lines around an edit that is in no function, and around a function
MOST_HOMES = 3     # a name that is defined in more files says little about which one is meant
MOST_USERS = 4     # a function that more files use does not tie any two of them together
MOST_NAMES = 400   # of one change
NAMED = 3

_WORD = re.compile(r"(?<![\w$])[A-Za-z_]\w{2,}(?!\w)")
_DEFINES = re.compile(
    r"^\s*(?:(?:export|default|public|private|protected|internal|static|final|abstract|async|pub|override|virtual)\s+)*"
    r"(?:(?:def|function\*?|func|fn|fun|sub|class|interface|struct|enum|trait|type|const|let|var|val)\s+(?:\([^)]*\)\s*)?"
    r"([A-Za-z_]\w{2,})|([A-Za-z_]\w{2,})\s*(?::[^=\n]{1,60})?=(?!=))"
)


@dataclass(slots=True)
class Near:
    """A file that did not change, with the parts that hang together with one that did."""

    path: str
    origin: str
    targets: list[Target]
    lines: int
    weight: int
    why: str


@dataclass(slots=True)
class _Link:
    origins: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    uses: dict[str, None] = field(default_factory=dict)
    gives: dict[str, None] = field(default_factory=dict)
    rows: set[int] = field(default_factory=set)


def _defined(rows: Iterable[str]) -> set[str]:
    return {found[1] or found[2] for row in rows if (found := _DEFINES.match(row))}


def _edited(path: str, spans: list[tuple[int, int]], text: list[str], symbols: list[Symbol]) -> tuple[set[str], set[str]]:
    """What the edited lines of a file define or belong to, and every name they mention."""
    names, near = set(), set()
    for first, last in spans:
        last = min(last, len(text))
        holders = [s for s in symbols if s.start <= last and first <= s.end]
        inner = [s for s in holders if not any(o is not s and s.start <= o.start and o.end <= s.end for o in holders)]
        names.update(s.name for s in inner)
        if inner:
            near.update(n for s in inner for n in range(s.start, s.end + 1))
        else:
            names |= _defined(text[max(0, first - 1):last])
        near.update(range(max(1, first - MARGIN), min(len(text), last + MARGIN) + 1))
    return names, {word for n in near if n <= len(text) for word in _WORD.findall(text[n - 1])}


def _parts(path: str, total: int, rows: set[int], symbols: list[Symbol]) -> tuple[list[Target], int]:
    """The whole of a short file, else the functions around these lines."""
    if total <= LONG:
        return [Target(path)], total
    spans = []
    for row in rows:
        inside = [s for s in symbols if s.start <= row <= s.end]
        best = min(inside, key=lambda s: s.end - s.start, default=None)
        first, last = (best.start, best.end) if best else (row, row)
        spans.append((max(1, first - MARGIN), min(total, last + MARGIN)))
    merged: list[list[int]] = []
    for first, last in sorted(spans):
        if merged and first <= merged[-1][1] + MARGIN:
            merged[-1][1] = max(merged[-1][1], last)
        else:
            merged.append([first, last])
    return [Target(path, a, b) for a, b in merged], sum(b - a + 1 for a, b in merged)


def _listed(names: Iterable[str]) -> str:
    names = list(names)
    return ", ".join(names[:NAMED]) + (f" and {len(names) - NAMED} more" if len(names) > NAMED else "")


def find(change: git.Change, inventory: Inventory, symbols: list[Symbol]) -> list[Near]:
    """Unchanged files that belong to this change, the most closely related first."""
    by_file: dict[str, list[Symbol]] = defaultdict(list)
    homes: dict[str, set[str]] = defaultdict(set)
    for symbol in symbols:
        by_file[symbol.file].append(symbol)
        homes[symbol.name].add(symbol.file)

    used_from: dict[str, dict[str, None]] = defaultdict(dict)     # edited name -> the changed files it belongs to
    called_from: dict[str, dict[str, None]] = defaultdict(dict)   # mentioned name -> the changed files that mention it
    for path in sorted(change.lines.keys() | change.taken.keys()):
        info = inventory.files.get(path)
        if info is not None and info.lang not in CODE_LANGS:
            continue
        gone = [row for _, row in change.taken.get(path, [])]
        names, words = _defined(gone), {word for row in gone for word in _WORD.findall(row)}
        if info is not None and path in change.lines:
            text = read_text(inventory.root / path).split("\n")
            more = _edited(path, change.lines[path], text, by_file[path])
            names, words = names | more[0], words | more[1]
        for name in sorted(names):
            if len(name) > 2 and not name.startswith("__") and len(homes[name] - {path}) < MOST_HOMES:
                used_from[name][path] = None
        for word in sorted(words & homes.keys()):
            if len(homes[word]) <= MOST_HOMES and path not in homes[word]:
                called_from[word][path] = None

    links: dict[str, _Link] = defaultdict(_Link)
    for name, origins in called_from.items():
        for symbol in (s for home in homes[name] for s in by_file[home] if s.name == name):
            if symbol.file not in change.lines:
                link = links[symbol.file]
                link.gives[name] = None
                link.rows.add(symbol.start)
                for origin in origins:
                    link.origins[origin] += 2
    wanted = sorted(used_from, key=lambda name: (-len(name), name))[:MOST_NAMES]
    if wanted:
        rx = re.compile(r"(?<![\w$])(?:" + "|".join(map(re.escape, wanted)) + r")(?!\w)")
        for path, info in inventory.files.items():
            if info.lang not in CODE_LANGS or path in change.lines:
                continue
            seen: set[str] = set()
            text = read_text(inventory.root / path)
            if not rx.search(text):
                continue
            for number, row in enumerate(text.split("\n"), 1):
                for name in rx.findall(row):
                    links[path].rows.add(number)
                    seen.add(name)
            for name in sorted(seen):
                links[path].uses[name] = None
                for origin in used_from[name]:
                    links[path].origins[origin] += 3

    out = []
    for path, link in links.items():
        origin = min(link.origins, key=lambda o: (-link.origins[o], o))
        targets, lines = _parts(path, inventory.files[path].lines, link.rows, by_file[path])
        why = [f"uses {_listed(link.uses)}"] if link.uses else []
        why += [f"defines {_listed(link.gives)}, which the change refers to"] if link.gives else []
        out.append(Near(path, origin, targets, lines, sum(link.origins.values()), one_line(
            f"{' and '.join(why)} ({'deleted with ' if origin not in inventory.files else 'edited in '}{origin})"
            if link.uses else f"{why[0]} ({origin})", 200)))
    return sorted(out, key=lambda n: (-n.weight, -inventory.files[n.path].risk, n.path))


def links(inventory: Inventory, symbols: list[Symbol]) -> dict[str, dict[str, float]]:
    """How strongly files hang together: a function that one other file uses says much, one that all use says nothing."""
    homes: dict[str, set[str]] = defaultdict(set)
    for symbol in symbols:
        if len(symbol.name) > 2 and not symbol.name.startswith("__"):
            homes[symbol.name].add(symbol.file)
    users: dict[str, list[str]] = defaultdict(list)
    for path, info in inventory.files.items():
        if info.lang in CODE_LANGS:
            for word in set(_WORD.findall(read_text(inventory.root / path))) & homes.keys():
                if path not in homes[word] and len(homes[word]) <= MOST_HOMES:
                    users[word].append(path)
    found: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    for name in sorted(users):
        if len(users[name]) > MOST_USERS:
            continue
        for user in users[name]:
            for home in sorted(homes[name]):
                strength = 1 / (len(users[name]) * len(homes[name]))
                found[user][home] += strength
                found[home][user] += strength
    return {path: dict(others) for path, others in found.items()}


def within(near: list[Near], lines: int) -> tuple[list[Near], list[Near]]:
    """The ones that fit into this many lines, and the rest."""
    chosen, left = [], []
    for item in near:
        if item.lines <= lines:
            chosen.append(item)
            lines -= item.lines
        else:
            left.append(item)
    return chosen, left
