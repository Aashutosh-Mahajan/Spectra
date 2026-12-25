"""Turning a repository into units of work.

A unit is what one agent session does: some lenses, some files it must read in
full, and the static candidates it must settle. Units are small enough to stay
well inside a context window, because attention drops long before it is full.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from spectra_audit import __version__, skills
from spectra_audit.audit.nearby import Near
from spectra_audit.audit.recon import entry_points
from spectra_audit.core.config import Config
from spectra_audit.core.inventory import Inventory
from spectra_audit.core.models import FileInfo, Finding, Step, Target, Unit, sev_rank
from spectra_audit.core.text import one_line
from spectra_audit.engine import secrets
from spectra_audit.engine.scan import Symbol


@dataclass(frozen=True)
class Depth:
    budget: int        # lines per session
    max_units: int
    threshold: int     # how relevant a file must be to a lens family
    verify_from: str   # lowest severity that gets a second opinion
    batch: int         # findings per verification session
    summary: bool
    around: int = 0    # lines of unchanged code that are read along with a change


DEPTH = {
    "quick": Depth(1200, 6, 4, "high", 5, False, 1200),
    "standard": Depth(1800, 20, 3, "medium", 5, True, 3600),
    "deep": Depth(2200, 60, 1, "low", 4, True, 8800),
}

FAMILIES: list[tuple[str, tuple[str, ...]]] = [
    ("Untrusted input", ("injection", "files-network", "client")),
    ("Identity & rules", ("access", "logic", "crypto-secrets")),
    ("Robustness", ("reliability", "data")),
    ("Delivery", ("infra", "pipeline")),
    ("AI features", ("ai",)),
    ("Native code", ("memory",)),
]

MOST_CANDIDATES = 20  # per session
MOST_ENTRIES = 60     # per session
TIED = 0.5            # how strongly a file must be tied to others to be read with them

AUDITED_KINDS = frozenset({"source", "config", "infra", "ci", "manifest"})


def families(lens_ids: Iterable[str], depth: str) -> list[tuple[str, tuple[str, ...]]]:
    """Which lenses share a session at this depth."""
    chosen = list(lens_ids)
    known = skills.lenses()
    if depth == "deep":
        return [(known[lens].name, (lens,)) for lens in chosen]
    groups = [(name, tuple(m for m in members if m in chosen)) for name, members in FAMILIES]
    if depth == "quick":
        code = tuple(m for _, members in groups[:3] + groups[4:] for m in members)
        groups = [("Overview", code), groups[3]]
    built_in = {m for _, members in FAMILIES for m in members}
    groups += [(known[lens].name, (lens,)) for lens in chosen if lens not in built_in]
    return [(name, members) for name, members in groups if members]


def score_files(inventory: Inventory, findings: list[Finding], lens_ids: list[str]) -> None:
    """Fill in ``signals`` (relevance per lens) and ``risk`` for every file worth reading."""
    lenses = [skills.lenses()[i] for i in lens_ids]
    weight: dict[str, int] = defaultdict(int)
    for finding in findings:
        if not finding.suppressed:
            weight[finding.file] += {5: 14, 4: 9, 3: 4}.get(sev_rank(finding.severity), 0)
    for info in inventory.files.values():
        if info.kind not in AUDITED_KINDS or not info.lines:
            continue
        text = inventory.text(info.path)
        info.signals = {lens.id: score for lens in lenses if (score := lens.relevance(info, text))}
        top = sorted(info.signals.values(), reverse=True)[:3]
        info.risk = sum(top) + min(len(entry_points(info, text)), 8) * 2 + min(weight[info.path], 30)


def wants_agent(finding: Finding) -> bool:
    """Whether a static finding needs judgement, as opposed to being a plain fact."""
    if finding.source != "static" or finding.suppressed or finding.package:
        return False
    if finding.rule.startswith("flow-") or finding.rule == "secret-hardcoded":
        return True
    if finding.rule.startswith("secret-"):
        return False
    return sev_rank(finding.severity) >= sev_rank("medium") and (
        finding.confidence != "high" or finding.lens in ("access", "injection", "client", "files-network", "ai"))


def slices(info: FileInfo, budget: int, symbols: list[Symbol]) -> list[Target]:
    """The whole file, or ranges that end between functions when it is too long for one session."""
    if info.lines <= budget * 1.25:
        return [Target(info.path)]
    starts = sorted({s.start for s in symbols if s.start > 1})
    out, first = [], 1
    while first <= info.lines:
        limit = first + budget - 1
        if limit >= info.lines or info.lines - limit < budget // 5:
            out.append(Target(info.path, first, info.lines))
            break
        cut = max((s - 1 for s in starts if first + budget // 2 <= s <= limit), default=limit)
        out.append(Target(info.path, first, cut))
        first = cut + 1
    return out


def _span(target: Target, files: dict[str, FileInfo]) -> int:
    return (target.end or files[target.path].lines) - target.start + 1


def _clusters(infos: list[FileInfo], budget: int, links: dict[str, dict[str, float]]) -> dict[str, str]:
    """The file that each file is grouped with. The riskiest gather what they are tied to most, up to one session."""
    files = {info.path: info for info in infos if info.lines <= budget}
    first_of: dict[str, str] = {}
    for info in sorted(files.values(), key=lambda f: (-f.risk, f.path)) if links else ():
        if info.path in first_of:
            continue
        room, pull = budget - info.lines, dict(links.get(info.path, {}))
        first_of[info.path] = info.path
        while pull:
            path = min(pull, key=lambda p: (-pull[p], p))
            if pull.pop(path) < TIED:
                break
            if path not in files or path in first_of or files[path].lines > room:
                continue
            first_of[path] = info.path
            room -= files[path].lines
            for other, strength in links.get(path, {}).items():
                if other not in first_of:
                    pull[other] = pull.get(other, 0) + strength
    return first_of


def _pack(infos: list[FileInfo], budget: int, symbols: dict[str, list[Symbol]], files: dict[str, FileInfo],
          near: dict[str, Near], links: dict[str, dict[str, float]] | None = None) -> list[list[Target]]:
    """Group files that work or sit together, without exceeding the line budget.

    Related code follows the change it belongs to. In a whole project, a route comes with the service and the
    database code it uses, because many defects only show when both sides are seen.
    """
    first_of = _clusters(infos, budget, links or {})
    size_of: dict[str, int] = defaultdict(int)
    for info in infos:
        size_of[first_of.get(info.path, info.path)] += info.lines

    def place(info: FileInfo) -> tuple[str, str, str]:
        origin = near[info.path].origin if info.path in near else first_of.get(info.path, info.path)
        return origin.rpartition("/")[0], origin, "" if origin == info.path else info.path

    packs: list[list[Target]] = [[]]
    used, folder, last = 0, None, ""
    for info in sorted(infos, key=place):
        home, origin, _ = place(info)
        whole = size_of[origin] if first_of and origin != last else 0  # a group that would be cut starts a new session
        if packs[-1] and used > budget * 0.5 and whole <= budget and used + whole > budget * 1.15:
            packs.append([])
            used = 0
        last = origin
        for target in near[info.path].targets if info.path in near else slices(info, budget, symbols.get(info.path, [])):
            size = _span(target, files)
            new_folder = folder is not None and home != folder and used > budget * 0.5
            if packs[-1] and (used + size > budget * 1.15 or new_folder):
                packs.append([])
                used = 0
            packs[-1].append(target)
            used += size
            folder = home
    return [p for p in packs if p]


def _area(targets: list[Target]) -> str:
    """The folder the unit is about, for its title."""
    if len({t.path for t in targets}) == 1:
        return targets[0].path
    parts = [t.path.split("/")[:-1] for t in targets]
    common = []
    for level in zip(*parts, strict=False):
        if len(set(level)) > 1:
            break
        common.append(level[0])
    if common:
        return "/".join(common)
    tops = sorted({p[0] for p in parts if p}) + ["root files"] * any(not p for p in parts)
    return ", ".join(tops[:3]) + (f" and {len(tops) - 3} more" if len(tops) > 3 else "")


def hunts(
    inventory: Inventory, findings: list[Finding], symbols: list[Symbol], config: Config,
    changed: dict[str, list[tuple[int, int]]] | None = None, near: list[Near] | None = None,
    links: dict[str, dict[str, float]] | None = None,
) -> tuple[list[Unit], list[Unit]]:
    """The units to run, best first, and the ones left out by the unit limit."""
    known = skills.lenses()
    lens_ids = [lens for lens in known if not config.lenses or lens in config.lenses]
    depth = DEPTH[config.depth]
    score_files(inventory, findings, lens_ids)
    by_file: dict[str, list[Symbol]] = defaultdict(list)
    for symbol in symbols:
        by_file[symbol.file].append(symbol)

    related = {n.path: n for n in near or []}
    origins = {n.origin for n in related.values()}  # edited code that unchanged code uses: read with it, relevant or not
    scope = [f for f in inventory.files.values()
             if (f.risk or f.path in origins) and (changed is None or f.path in changed)]
    if config.depth == "quick":  # the riskiest files, as many as the sessions can hold
        room, picked = depth.budget * (config.max_units or depth.max_units), []
        for info in sorted(scope, key=lambda f: -f.risk):
            if room > 0:
                picked.append(info)
                room -= info.lines
        scope = picked
    scope += [inventory.files[path] for path in related]

    # Relevance decides what is worth a session. When everything fits into one, it is all worth it.
    lines = sum(f.lines for f in scope if f.path not in related)  # what comes along must not push out what was edited
    threshold = 1 if lines <= depth.budget else depth.threshold
    leads: dict[str, set[str]] = defaultdict(set)
    for finding in findings:
        if wants_agent(finding):
            leads[finding.file].add(finding.lens)

    def fits(info: FileInfo, members: tuple[str, ...], least: int) -> bool:
        return bool(leads[info.path].intersection(members)) or max((info.signals.get(m, 0) for m in members), default=0) >= least

    planned: list[tuple[int, Unit]] = []
    groups = families(lens_ids, config.depth)
    parts = {name: [f for f in scope if f.path not in related and fits(f, members, threshold)] for name, members in groups}
    # Related code is read with the change it belongs to, whatever else it is relevant for, and neither is dropped.
    home = next((name for name, members in groups if "access" in members), groups[0][0] if groups else "")
    taken = {f.path for files in parts.values() for f in files}
    if groups:
        parts[home] += [f for f in scope if f.path in origins and f.path not in taken]
    placed: set[str] = set()
    for name, members in groups:
        here = {f.path for f in parts[name]}
        joined = [path for path, n in related.items()
                  if (n.origin in here and path not in placed) or fits(inventory.files[path], members, threshold)]
        placed.update(joined)
        parts[name] += [inventory.files[path] for path in joined]
    if groups and (alone := [inventory.files[path] for path in related if path not in placed]):
        parts[home] += alone
    for name, members in groups:
        chosen = parts[name]
        units = []
        for targets in _pack(chosen, depth.budget, by_file, inventory.files, related, links):
            paths = {t.path for t in targets}
            present = [m for m in members if any(inventory.files[p].signals.get(m) or m in leads[p] for p in paths)]
            present = present or [m for m in ("access", "logic") if m in members] or list(members[:2])
            if config.depth == "quick" and len(present) > 4:
                present = sorted(present, key=lambda m: -sum(inventory.files[p].signals.get(m, 0) for p in paths))[:4]
                present.sort(key=list(known).index)
            risk = sum(sorted((inventory.files[p].risk for p in paths), reverse=True)[:4])
            units.append(Unit(
                "", "hunt", lenses=present, targets=targets, title=f"{name}: {_area(targets)}", risk=risk,
                lines=sum(_span(t, inventory.files) for t in targets),
            ))
        units.sort(key=lambda u: -u.risk)
        planned.extend(enumerate(units))
    # Every family gets its best unit before any family gets a second one.
    planned.sort(key=lambda item: (item[0] > 0, -item[1].risk))
    ordered = [unit for _, unit in planned]
    limit = config.max_units or depth.max_units
    running, left_out = ordered[:limit], ordered[limit:]
    _assign(running, [f for f in findings if wants_agent(f)])
    for unit in running:
        if "access" in unit.lenses:
            entries = _entries(unit, inventory)
            unit.entries, unit.unasked = entries[:MOST_ENTRIES], max(0, len(entries) - MOST_ENTRIES)
    return running, left_out


def _entries(unit: Unit, inventory: Inventory) -> list[Step]:
    """The entry points in what the unit reads. Its session has to say who can use each of them."""
    out = []
    for target in unit.targets:
        info = inventory.files[target.path]
        last = target.end or info.lines
        text = inventory.text(target.path)
        found = [e for e in entry_points(info, text) if target.start <= e.line <= last]
        if found:  # a route may carry a password or a key as an argument
            rows = secrets.redact(text).split("\n")
            out += [Step(e.file, e.line, one_line(rows[e.line - 1], 120)) for e in found]
    return out


def _covers(unit: Unit, finding: Finding) -> bool:
    return any(t.path == finding.file and t.start <= finding.line and (not t.end or finding.line <= t.end)
               for t in unit.targets)


def _assign(units: list[Unit], candidates: list[Finding]) -> None:
    """Give each candidate to one unit: the one with the right lens, else any that reads the file.

    A session gets no more than it can settle with care. What is over stays in
    the report as an unreviewed static finding.
    """
    for finding in candidates:
        reading = [u for u in units if _covers(u, finding) and len(u.candidates) < MOST_CANDIDATES]
        fitting = [u for u in reading if finding.lens in u.lenses] or reading
        if fitting:
            min(fitting, key=lambda u: len(u.candidates)).candidates.append(finding.id)


def contested(finding: Finding) -> bool:
    """Whether the first reviewer dismissed a lead that is too serious for one opinion."""
    return (finding.source == "static" and finding.status == "refuted" and not finding.suppressed
            and sev_rank(finding.severity) >= sev_rank("high") and wants_agent(finding))


def played_down(finding: Finding) -> bool:
    """Whether the scan had called this critical or high and the reviewer who reported it did not."""
    return finding.lead.startswith(("critical", "high"))


def verifications(findings: list[Finding], config: Config) -> list[Unit]:
    """Second-opinion units for findings nobody has tried to refute."""
    depth = DEPTH[config.depth]
    floor = sev_rank(depth.verify_from)
    waiting = [
        f for f in findings
        if f.status == "open" and not f.suppressed and (played_down(f) or (
            sev_rank(f.severity) >= floor
            and (f.source == "agent" or (wants_agent(f) and sev_rank(f.severity) >= sev_rank("high")))))
    ]
    waiting.sort(key=lambda f: (f.file, f.line))
    units = []
    for start in range(0, len(waiting), depth.batch):
        group = waiting[start:start + depth.batch]
        targets = list(dict.fromkeys(f.file for f in group))
        units.append(Unit(
            "", "verify", lenses=sorted({f.lens for f in group}), findings=[f.id for f in group],
            targets=[Target(p) for p in targets], title=f"Second opinion: {_area([Target(p) for p in targets])}",
            risk=max(sev_rank(f.severity) for f in group),
        ))
    return sorted(units, key=lambda u: -u.risk)


def cache_key(unit: Unit, files: dict[str, FileInfo], candidates: list[Finding], agent: str, model: str,
              changed: dict[str, list] | None = None, taken: dict[str, list] | None = None,
              deleted: list[str] | None = None, near: dict[str, str] | None = None) -> str:
    """Changes whenever a different result could come out."""
    known = skills.lenses()
    basis = [__version__, agent, model, skills.role("hunter")]
    basis += [known[lens].render() for lens in unit.lenses]
    basis += [f"{t}@{files[t.path].sha}" for t in unit.targets]
    basis += sorted(f.fingerprint for f in candidates)
    if changed is not None:  # the session is told which lines are new
        here = {t.path for t in unit.targets}
        basis += [f"deleted:{deleted or []}"]
        basis += ["change", *(f"{p}@{changed.get(p)}{(near or {}).get(p, '')}" for p in sorted(here))]
        basis += [f"{p}@{rows}" for p, rows in sorted((taken or {}).items()) if p in here or p not in files]
    return hashlib.sha256("\x1f".join(basis).encode()).hexdigest()[:32]
