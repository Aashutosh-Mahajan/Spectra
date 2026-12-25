"""The life of a run: prepare, hunt, verify, summarise, finish.

The command line and the interactive MCP server drive the same functions, so an
audit started from inside an editor is the same audit.
"""

from __future__ import annotations

import re
import time
from collections.abc import Container
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path
from typing import Any

from spectra_audit import __version__
from spectra_audit.audit import judge, nearby, plan, recon
from spectra_audit.core import git, suppress
from spectra_audit.core.config import PROJECT_FILE, Config
from spectra_audit.core.inventory import CODE_LANGS, MAX_BYTES, Inventory, build, language_of, skipped_path
from spectra_audit.core.models import Finding, Step, Unit, order
from spectra_audit.core.paths import is_protected
from spectra_audit.core.store import Store, new_run, prune
from spectra_audit.core.suppress import BASELINE_FILE
from spectra_audit.core.text import one_line
from spectra_audit.engine import probe, scan, secrets

STAGES = ("hunt", "verify", "synthesize", "done")


@dataclass(slots=True)
class Prepared:
    """A run that is scanned and planned, with nothing sent to an agent yet."""

    run_id: str
    folder: Path
    store: Store
    inventory: Inventory
    units: list[Unit]
    left_out: list[Unit]


@dataclass(slots=True)
class Scanned:
    """What the static part found, before anything is planned or written."""

    inventory: Inventory
    result: scan.ScanResult
    change: git.Change | None = None
    around: list[nearby.Near] | None = None
    ties: dict[str, dict[str, float]] | None = None

    @property
    def changed(self) -> dict[str, list[tuple[int, int]]] | None:
        return self.change.lines if self.change else None

    def outlook(self, config: Config) -> tuple[list[Unit], list[Unit]]:
        """The sessions a depth would run, and the ones its limit leaves out."""
        return plan.hunts(self.inventory, order(self.result.findings), self.result.symbols, config, self.changed,
                          self.near(config)[0], self.links(config))

    def links(self, config: Config) -> dict[str, dict[str, float]]:
        """Which files use each other, for a whole audit that does not fit into one session."""
        if self.change is not None or sum(f.lines for f in self.inventory.files.values()) <= plan.DEPTH[config.depth].budget:
            return {}
        if self.ties is None:
            self.ties = nearby.links(self.inventory, self.result.symbols)
        return self.ties

    def near(self, config: Config) -> tuple[list[nearby.Near], list[nearby.Near]]:
        """Unchanged code that belongs to the change: what is read along with it, and what does not fit this depth."""
        if self.change is None:
            return [], []
        if self.around is None:
            self.around = nearby.find(self.change, self.inventory, self.result.symbols)
        return nearby.within(self.around, plan.DEPTH[config.depth].around)


def _changes(root: Path, ref: str, inventory: Inventory, config: Config) -> git.Change:
    change = git.compare(root, ref)
    for path in change.lines.keys() & inventory.files.keys():
        if re.search(rb"\r(?!\n)", (inventory.root / path).read_bytes()):  # line breaks that git does not count
            change.lines[path] = [git.WHOLE]
    change.deleted_code = [
        path for path in change.deleted if language_of(path) in CODE_LANGS and not is_protected(path)
        and not skipped_path(path, config.include, config.exclude, config.only, tracked=True)
    ]
    deleted = set(change.deleted_code)
    names = [path for path, rows in change.removed.items() if rows and (path in inventory.files or path in deleted)]
    for path, old in git.old_texts(root, change.base, names, MAX_BYTES):
        rows = change.removed[path]
        masked = secrets.redact(old).split("\n")
        change.taken[path] = [(gap, masked[n - 1].rstrip("\r")[:400]) for gap, n in rows if 0 < n <= len(masked)]
    return change


def scan_project(
    root: Path, config: Config, diff: str = "", progress: scan.Progress | None = None, history: bool = False,
) -> Scanned:
    """Inventory plus static scan, without writing anything."""
    if progress:
        progress("files", 0, 1)
    inventory = build(root, config.include, config.exclude, config.only, config.trust)
    if progress:
        progress("files", 1, 1)
    change = _changes(root, diff, inventory, config) if diff else None
    changed = change.lines if change else None
    result = scan.run(inventory, config, changed, progress, history)
    if config.trust and (edited := [name for name in (PROJECT_FILE, BASELINE_FILE) if name in (changed or {})]):
        result.notes.append(f"This change edits {' and '.join(edited)}, which decides what is reported. "
                            "Look at that part yourself.")
    return Scanned(inventory, result, change)


def _named(paths: list[str]) -> str:
    return ", ".join(one_line(path) for path in paths[:3]) + (f" and {len(paths) - 3} more" if len(paths) > 3 else "")


def prepare(
    root: Path, config: Config, diff: str = "", progress: scan.Progress | None = None, history: bool = False,
    agents: bool = True, scanned: Scanned | None = None,
) -> Prepared:
    """Scan the project (unless that was done), plan the sessions and record both in a new run."""
    scanned = scanned or scan_project(root, config, diff, progress, history)
    # The planning and review stages no longer need the scan's parser process.
    probe.helper.close()
    inventory, result, changed = scanned.inventory, scanned.result, scanned.changed
    if progress:
        progress("plan", 0, 1)
    began = time.time()
    run_id, folder = new_run(root)
    store = Store(folder / "run.db")
    findings = store.add_findings(order(result.findings))
    units: list[Unit] = []
    left_out: list[Unit] = []
    near: list[nearby.Near] = []
    notes = list(result.notes)
    change = scanned.change
    if agents:
        near, far = scanned.near(config)
        units, left_out = plan.hunts(inventory, findings, result.symbols, config, changed, near, scanned.links(config))
        planned = {t.path for unit in units + left_out for t in unit.targets}
        unread = [path for path in sorted(changed or ()) if path not in planned and path in inventory.files
                  and inventory.files[path].lang in CODE_LANGS and inventory.files[path].lines]
        if unread:
            notes.append(f"Edited, but not read by an agent, because little in it concerns the lenses of this audit: "
                         f"{_named(unread)}.")
        if far:
            notes.append(f"More unchanged code uses what this change edits, or is used by it, and was not read: "
                         f"{_named([n.path for n in far])}. A deeper audit reads more of it.")
    if change and change.deleted_code and not near and not any(
        inventory.files[path].lang in CODE_LANGS for path in change.lines.keys() & inventory.files.keys()
    ):
        notes.append(f"This change takes files away ({_named(change.deleted_code)}). "
                     "Audit the whole project to check what relied on them.")
    store.put_files(inventory.files.values())
    store.put_symbols((s.name, s.owner, s.file, s.start, s.end) for s in result.symbols)
    for unit in units:
        store.add_unit(unit)
    entries = sorted({(e.file, e.line, e.note) for unit in units for e in unit.entries})
    store.set("reach", recon.reach([Step(*e) for e in entries], inventory, result.symbols))
    for key, value in {
        "version": __version__, "root": str(root), "name": root.name, "started": began - result.seconds,
        "stage": "hunt" if agents else "done",
        "config": _plain(config), "brief": recon.brief(inventory), "git": git.head(root), "diff": diff,
        "changed": changed, "changed_files": len(changed) if changed is not None else 0,
        "taken": scanned.change.taken if scanned.change else {}, "deleted": scanned.change.deleted if scanned.change else [],
        "unlisted": [replace(f, code="", description="", trace=[]).to_dict() for f in result.unlisted],
        "skipped": dict(inventory.skipped), "protected": len(inventory.protected), "notes": [one_line(n) for n in notes],
        "near": {n.path: n.why for n in near},
        "packages": result.packages, "scan_seconds": round(result.seconds, 2),
        "left_out": {"units": len(left_out), "lines": sum(u.lines for u in left_out),
                     "files": sorted({t.path for u in left_out for t in u.targets})[:200]},
    }.items():
        store.set(key, value)
    if not agents:  # a static scan ends here
        store.set("finished", time.time())
    if progress:
        progress("plan", 1, 1)
    prune(root)
    return Prepared(run_id, folder, store, inventory, units, left_out)


def _plain(config: Config) -> dict[str, Any]:
    data = asdict(config)
    for private in ("custom_agents", "notices", "sources"):
        data.pop(private)
    return data


def config_of(store: Store) -> Config:
    """The settings the run was started with."""
    known = {f.name for f in fields(Config)}
    return Config(**{k: v for k, v in store.get("config", {}).items() if k in known})


def place(store: Store, finding: Finding, lines: list[str]) -> None:
    """Work out whether the project accepts this finding and whether it lies in what is being judged."""
    root = Path(store.get("root"))
    finding.suppressed = ""
    if config_of(store).trust:
        here = {f.fingerprint for state in ("live", "merged") for f in store.findings(state=state) if f.id != finding.id}
        free = [e for e in suppress.load_baseline(root)  # what is accepted and still there does not stand for a second defect
                if e.get("fingerprint") == finding.fingerprint or e.get("fingerprint") not in here]
        finding.suppressed = suppress.reason(finding, lines, free)
    finding.earlier = is_earlier(store, finding)


def is_earlier(store: Store, finding: Finding) -> bool:
    """Whether the audit is about a change that this finding has nothing to do with."""
    changed = store.get("changed")
    if changed is None or outside(store).intersection(step.file for step in finding.trace):
        return False
    inside = [(start, end) for _, _, _, start, end in store.symbols(file=finding.file) if start <= finding.line <= end]
    innermost = sorted(inside, key=lambda span: span[1] - span[0])[:1]
    return not scan.touches(finding, changed, innermost)


def outside(store: Store, files: Container[str] | None = None) -> set[str]:
    """Files that the change deletes or edits and that are not audited. A check may have been in one of them."""
    named = {*store.get("deleted", []), *(store.get("changed") or {})}
    files = store.files() if named and files is None else files
    return {path for path in named if path not in files}


def place_with(store: Store, finding: Finding, lines: list[str], lead: Finding | None) -> None:
    """:func:`place` for a report that replaces a lead of the scan, which may know the way from the change to the defect."""
    place(store, finding, lines)
    if lead is not None:
        for name, value in judge.inherit(lead, finding).items():
            if name in ("lead", "earlier", "trace"):
                setattr(finding, name, value)


def advance(store: Store) -> str:
    """Open the next stage once the current one has no work left. Returns the stage that is active now."""
    config = config_of(store)
    while (stage := store.get("stage", "hunt")) != "done":
        with store.transaction():  # one worker opens a stage; the others see it already open
            busy = any(u.status in ("pending", "running") for u in store.units(kind=stage))
            if store.get("stage", "hunt") == stage and not busy:
                following = STAGES[STAGES.index(stage) + 1]
                for unit in _open(following, store, config):
                    store.add_unit(unit)
                store.set("stage", following)
                if following == "done":
                    store.set("finished", time.time())
        if busy:
            return stage
    return "done"


def _open(stage: str, store: Store, config: Config) -> list[Unit]:
    if stage == "verify":
        found = judge.settle(store)
        for lead in [f for f in found if plan.contested(f)]:
            by = next((u.id for u in store.units(kind="hunt") if lead.id in u.candidates), "")
            twin = next((f for f in found if f.counts and f.unit != by and judge.same_defect(f, lead)
                         and judge.same_place(f, lead) and not judge.outranks(lead, f)
                         and (lead.earlier or not f.earlier)), None)
            if twin:  # another session reported what this one dismissed
                judge.fold(store, lead, twin)
                continue
            store.update_finding(lead.id, status="open")
            lead.status = "open"
        return plan.verifications(found, config)
    if stage == "synthesize":
        live = [f for f in judge.settle(store) if f.counts]
        if plan.DEPTH[config.depth].summary and live and store.units(kind="hunt"):
            return [Unit("", "synthesize", findings=[f.id for f in live], title="Summary")]
    return []


def final_findings(store: Store) -> list[Finding]:
    """Every finding of a finished run, duplicates folded, most urgent first."""
    return judge.settle(store)
