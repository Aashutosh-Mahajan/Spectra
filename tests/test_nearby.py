"""A change is judged together with the unchanged code it can break."""

from __future__ import annotations

import subprocess
from unittest.mock import patch

import pytest
from conftest import write_tree

from spectra_audit.audit import nearby, plan, stages
from spectra_audit.core import git
from spectra_audit.core.config import Config
from spectra_audit.core.models import Target
from spectra_audit.server.desk import Desk

LOADER = """from flask import abort, session

def load_note(number):
    note = NOTES[number]
    if note.owner != session["user"]:
        abort(404)
    return note
"""
READER = """from flask import Blueprint
from app.access import load_note

notes = Blueprint("notes", __name__)

@notes.get("/notes/<int:number>")
def show_note(number):
    return load_note(number).body
"""
OPEN_LOADER = LOADER.replace('    if note.owner != session["user"]:\n        abort(404)\n', "")
ROUTES = """import { branchLedger } from "../services/loans";
router.get("/branches/:branch/ledger", coordinator, localBranch, (req, res) => {
  res.json(branchLedger(req.params.branch));
});
"""
SERVICE = """export function branchLedger(branch: string) {
  return loans.filter((loan) => loan.branch === branch).map((loan) => loan.charge);
}
"""


@pytest.fixture
def changed(tmp_path):
    """A scanned project whose files went from one state to another."""
    def build(before: dict[str, str], after: dict[str, str | None], **settings) -> tuple[stages.Scanned, stages.Prepared]:
        root = write_tree(tmp_path / "project", before)

        def run(*args: str) -> str:
            return subprocess.check_output(["git", "-c", "core.autocrlf=false", *args], cwd=root).decode().strip()

        run("init", "-q")
        run("add", ".")
        tree = run("write-tree")
        for path, text in after.items():
            (root / path).unlink() if text is None else (root / path).write_text(text, encoding="utf-8", newline="\n")
        config = Config(offline=True, **settings)
        with patch.object(git, "merge_base", return_value=tree):
            scanned = stages.scan_project(root, config, diff="base")
        return scanned, stages.prepare(root, config, "base", scanned=scanned)
    return build


def read(units: list) -> set[str]:
    return {t.path for u in units for t in u.targets}


@pytest.mark.parametrize("depth", ["quick", "standard", "deep"])
def test_a_check_taken_from_a_helper_brings_in_the_code_that_relied_on_it(changed, depth):
    scanned, ready = changed({"app/access.py": LOADER, "app/notes.py": READER, "app/other.py": "def add(a, b):\n    return a + b\n"},
                             {"app/access.py": OPEN_LOADER}, depth=depth)
    assert read(ready.units) == {"app/access.py", "app/notes.py"}
    access = next(u for u in ready.units if "access" in u.lenses)
    assert {t.path for t in access.targets} == {"app/access.py", "app/notes.py"}, "one session sees both"
    brief = Desk(scanned.inventory.root, ready.store, unit_id=access.id).next()
    assert "- app/notes.py: uses load_note (edited in app/access.py)" in brief
    assert "app/notes.py: nothing" not in brief and "abort(404)" in brief


def test_a_guard_taken_from_a_route_brings_in_what_the_route_calls(changed):
    _, ready = changed({"src/routes/loans.ts": ROUTES, "src/services/loans.ts": SERVICE, "src/clock.ts": "export const now = 1;\n"},
                       {"src/routes/loans.ts": ROUTES.replace("coordinator, localBranch, ", "coordinator, ")}, depth="quick")
    assert read(ready.units) == {"src/routes/loans.ts", "src/services/loans.ts"}
    assert ready.store.get("near") == {
        "src/services/loans.ts": "defines branchLedger, which the change refers to (src/routes/loans.ts)"}


def test_what_used_a_deleted_file_is_read(changed):
    _, ready = changed({"app/access.py": LOADER, "app/notes.py": READER}, {"app/access.py": None})
    assert read(ready.units) == {"app/notes.py"}
    assert ready.store.get("near") == {"app/notes.py": "uses load_note (deleted with app/access.py)"}
    assert not any("takes files away" in note for note in ready.store.get("notes"))


def test_of_a_long_file_only_the_functions_that_matter_are_read(changed):
    filler = "".join(f"def step_{n}(x):\n    y = x + {n}\n    return y\n\n" for n in range(300))
    scanned, _ = changed({"app/access.py": LOADER, "app/notes.py": READER + "\n\n" + filler}, {"app/access.py": OPEN_LOADER})
    (near,), left = scanned.near(Config())
    assert not left and near.lines < 60 and near.lines == sum(t.end - t.start + 1 for t in near.targets)
    assert any(t.start <= 8 <= t.end for t in near.targets)


def test_what_does_not_fit_is_named(changed):
    readers = {f"app/notes_{n:02}.py": READER.replace("show_note", f"show_{n}") + "# more\n" * 380 for n in range(6)}
    scanned, ready = changed({"app/access.py": LOADER, **readers}, {"app/access.py": OPEN_LOADER}, depth="quick")
    near, left = scanned.near(Config(depth="quick"))
    assert len(near) == 3 and len(left) == 3 and sum(n.lines for n in near) <= plan.DEPTH["quick"].around
    assert any("was not read: app/notes_03.py, app/notes_04.py, app/notes_05.py." in note for note in ready.store.get("notes"))


def test_common_names_and_whole_audits_bring_in_nothing(changed):
    many = {f"lib/m{n}.py": f"def handle(x):\n    return x + {n}\n" for n in range(5)}
    scanned, ready = changed({**many, "lib/user.py": "from lib.m0 import handle\n\nprint(handle(1))\n"},
                             {"lib/m0.py": "def handle(x):\n    return x - 1\n"})
    assert scanned.near(Config()) == ([], []) and ready.store.get("near") == {}
    whole = stages.scan_project(scanned.inventory.root, Config(offline=True))
    assert whole.near(Config()) == ([], [])


def test_definitions_are_recognized():
    rows = ["export async function save(x) {", "export const limit = 5;", "func (s *Store) Load(id int) {", "pub fn check() {",
            "    LIMIT: int = 5", "  if (a == b) {", "    public static class Guard {", "return total"]
    assert nearby._defined(rows) == {"save", "limit", "Load", "check", "LIMIT", "Guard"}


def test_a_route_is_read_with_its_service_and_its_database_code(tmp_path):
    """Three layers in three folders. By folder, no session would see one feature from end to end."""
    files, filler = {}, "# notes\n" * 330
    for name in ("orders", "refunds", "invoices", "parcels"):
        files[f"routes/{name}.py"] = (f"from flask import request\n\n@app.get('/{name}/<int:number>')\ndef show_{name}(number):\n"
                                      f"    return load_{name}(number, request.args)\n{filler}")
        files[f"services/{name}.py"] = f"def load_{name}(number, options):\n    return select_{name}(number)\n{filler}"
        files[f"storage/{name}.py"] = f"def select_{name}(number):\n    return db.execute('select 1 where id = ?', [number])\n{filler}"
    root = write_tree(tmp_path / "project", files)
    scanned = stages.scan_project(root, Config(offline=True))
    inventory, links = scanned.inventory, scanned.links(Config())
    assert len(inventory.files) == 12
    assert links["routes/orders.py"] == {"services/orders.py": 1.0}
    infos = list(inventory.files.values())
    packs = [{t.path for t in p} for p in plan._pack(infos, 1200, {}, inventory.files, {}, links)]
    assert sorted(map(len, packs)) == [3, 3, 3, 3]
    assert all(len({path.split("/")[1] for path in pack}) == 1 for pack in packs), "one feature for each session"
    by_folder = plan._pack(infos, 1200, {}, inventory.files, {})
    assert sum(map(len, by_folder)) == 12
    assert not any({"routes/orders.py", "services/orders.py", "storage/orders.py"} <= {t.path for t in p} for p in by_folder)


def test_what_everybody_uses_ties_nothing_together(tmp_path):
    files = {f"app/part_{n}.py": f"def run_{n}():\n    return connect_store()\n" for n in range(8)}
    root = write_tree(tmp_path / "project", files | {"app/store.py": "def connect_store():\n    return 1\n"})
    scanned = stages.scan_project(root, Config(offline=True))
    assert nearby.links(scanned.inventory, scanned.result.symbols) == {}
    assert scanned.links(Config()) == {}, "not even looked at when all fits into one session"


@pytest.mark.parametrize("depth", ["quick", "standard"])
@pytest.mark.parametrize("over", [0, 1])
def test_related_code_never_pushes_out_what_was_edited(tmp_path, depth, over):
    """Two edited files that are hardly relevant and one long caller: exactly the size of a session, and one line above."""
    budget = plan.DEPTH[depth].budget
    weak = "try:\n    x = 1\nexcept Exception:\n    pass\n" + "# more\n" * 96
    store = "def tidy(rows):\n    return sorted(rows)\n" + "# more\n" * 98
    caller = "from store import tidy\n\ndef run(rows):\n    return tidy(rows)\n" + "# more\n" * (budget - 204 + over)
    root = write_tree(tmp_path / "project", {"store.py": store, "weak.py": weak, "caller.py": caller})
    scanned = stages.scan_project(root, Config(offline=True, depth=depth))
    files, size = scanned.inventory.files, budget - 200 + over
    assert sum(f.lines for f in files.values()) == budget + over and files["caller.py"].lines == size
    near = [nearby.Near("caller.py", "store.py", [Target("caller.py")], size, 3, "uses tidy()")]
    edited = {"store.py": [(1, 1)], "weak.py": [(1, 1)]}
    running, left = plan.hunts(scanned.inventory, [], scanned.result.symbols, Config(depth=depth), edited, near)
    assert files["store.py"].risk == 0 and 0 < max(files["weak.py"].signals.values()) < plan.DEPTH[depth].threshold
    assert {t.path for unit in running for t in unit.targets} == {"store.py", "weak.py", "caller.py"} and not left
    assert any({"store.py", "caller.py"} <= {t.path for t in unit.targets} for unit in running) or over


def test_edited_code_that_nobody_reads_is_named(tmp_path):
    root = write_tree(tmp_path / "project", {"plain.py": "def tidy(rows):\n    return sorted(rows)\n"})
    for command in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
        subprocess.run(["git", *command], cwd=root, check=True, capture_output=True)
    (root / "plain.py").write_text("def tidy(rows):\n    return list(rows)\n", encoding="utf-8")
    prepared = stages.prepare(root, Config(offline=True), "HEAD")
    try:
        assert not prepared.units
        assert any(n.startswith("Edited, but not read by an agent") and "plain.py" in n for n in prepared.store.get("notes"))
    finally:
        prepared.store.close()
