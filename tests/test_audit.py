"""Planning, stage changes and judging."""

from __future__ import annotations

import threading

import pytest
from conftest import write_tree

from spectra_audit import skills
from spectra_audit.audit import judge, plan, recon, stages
from spectra_audit.core.config import Config
from spectra_audit.core.inventory import build
from spectra_audit.core.models import FileInfo, Finding, Step, Target, Unit
from spectra_audit.core.store import Store
from spectra_audit.engine import scan
from spectra_audit.engine.scan import Symbol


def finding(**changes) -> Finding:
    base = {"title": "SQL built from input", "severity": "high", "file": "a.py", "line": 10, "lens": "injection", "cwe": "CWE-89"}
    return Finding(**{**base, **changes})


# -- recon ----------------------------------------------------------------

def test_brief_states_facts_about_the_project(shop):
    text = recon.render(recon.brief(build(shop)))
    assert "Flask" in text and "python 108" in text
    assert "6 entry points" in text
    assert "app (103)" in text


def test_the_code_behind_an_entry_point(tmp_path):
    write_tree(tmp_path, {
        "server.js": "const express = require('express')\nconst { listOrders, requireUser } = require('./orders')\nconst app = express()\n"
                     "app.get('/orders', requireUser, listOrders)\napp.post('/save', (req, res) => {\n  store(req.body)\n})\n\n"
                     "function store(body) {\n  return body\n}\n",
        "orders.js": "function requireUser(req, res, next) {\n  next()\n}\n\nfunction listOrders(req, res) {\n  res.json(query(req.query.q))\n}\n\n"
                     "function query(q) {\n  return q\n}\n\nfunction unrelated() {\n  return 1\n}\n",
        "urls.py": "from django.urls import path\nimport views\n\nurlpatterns = [\n    path('detail', views.detail),\n]\n",
        "views.py": "def detail(request):\n    return load(request.GET['id'])\n\n\ndef load(key):\n    return key\n"})
    files = build(tmp_path)
    symbols = scan.run(files, Config(offline=True)).symbols
    entries = [e for path in ("server.js", "urls.py") for e in recon.entry_points(files.files[path], files.text(path))]
    found = recon.reach(entries, files, symbols)
    assert found["server.js:4"] == {"own": [("server.js", 4, 4), ("orders.js", 5, 7), ("orders.js", 1, 3)], "calls": [("orders.js", 9, 11)]}
    assert found["server.js:5"]["own"][0] == ("server.js", 5, 7) and found["server.js:5"]["calls"] == [("server.js", 9, 11)]
    assert found["urls.py:5"]["own"][1:] == [("views.py", 1, 2)] and found["urls.py:5"]["calls"] == [("views.py", 5, 6)]


@pytest.mark.parametrize(("path", "text", "lines"), [
    ("a.py", "@app.get('/x')\ndef x(): ...\n# @app.get('/old')\n@bp.route(\n  '/y')\ndef y(): ...\n", [1, 4]),
    ("urls.py", "urlpatterns = [\n    path('orders/<int:id>/', views.order),\n]\n", [2]),
    ("s.js", "import express from 'express'\napp.get('/x', (req, res) => res.send(1))\nrouter.post('/y', save)\n", [2, 3]),
    ("page.jsx", "import api from './api'\nexport const load = () => api.get('/orders')\n", []),
    ("actions.ts", "'use server'\n\nexport async function save(d) {}\nfunction helper() {}\nexport const drop = async (id) => {}\n", [3, 5]),
    ("form.tsx", "export default function Page() {\n  const a = 1\n  const b = 2\n  const c = 3\n  async function go(d) {\n    'use server'\n  }\n}\n",
     [6]),
    ("app/api/x/route.ts", "export async function GET(req) {}\nexport const POST = handler\n", [1, 2]),
    ("A.java", "@RestController\n@RequestMapping(\"/api\")\npublic class A {\n  @GetMapping(\"/x\")\n  public X x() {}\n}\n", [4]),
    ("m.go", 'package main\nfunc main() {\n\thttp.HandleFunc("/x", x)\n\tr.GET("/y", y)\n}\n', [3, 4]),
    ("config/routes.rb", "Rails.application.routes.draw do\n  resources :orders\n  get '/health', to: 'h#ok'\nend\n", [2, 3]),
    ("main.rs", '#[get("/x")]\nasync fn x() {}\nlet a = Router::new().route("/y", get(y));\n', [1, 3]),
    ("tests/test_a.py", "@app.get('/x')\ndef x(): ...\n", []),
])
def test_entry_points_are_where_requests_come_in(tmp_path, path, text, lines):
    write_tree(tmp_path, {path: text})
    files = build(tmp_path)
    info = files.files[path]
    assert [e.line for e in recon.entry_points(info, files.text(path))] == lines


def test_brief_of_an_empty_folder(tmp_path):
    assert "no code" in recon.render(recon.brief(build(tmp_path)))


# -- slicing and packing --------------------------------------------------

def test_short_files_stay_whole_and_long_ones_split_between_functions():
    assert plan.slices(FileInfo("a.py", 1, 1200, "python", "x"), 1000, []) == [Target("a.py")]
    symbols = [Symbol(f"f{i}", "", "a.py", i * 90 + 1, i * 90 + 80) for i in range(30)]
    parts = plan.slices(FileInfo("a.py", 1, 2700, "python", "x"), 1000, symbols)
    assert parts[0].start == 1 and parts[-1].end == 2700
    for before, after in zip(parts, parts[1:], strict=False):
        assert after.start == before.end + 1, "no gap and no overlap"
        assert (after.start - 1) % 90 == 0, "cut where a function starts"
    assert all(p.end - p.start + 1 <= 1000 for p in parts)


def test_a_long_file_without_functions_is_still_covered_exactly_once():
    parts = plan.slices(FileInfo("a.sql", 1, 5003, "sql", "x"), 1000, [])
    lines = [n for p in parts for n in range(p.start, p.end + 1)]
    assert lines == list(range(1, 5004))


@pytest.mark.parametrize("depth", ["quick", "standard", "deep"])
def test_every_relevant_file_is_planned_or_named_as_left_out(shop, depth):
    ready = stages.prepare(shop, Config(offline=True, depth=depth))
    planned = {t.path for u in ready.units + ready.left_out for t in u.targets}
    assert {"app/routes.py", "app/billing.py", "app/auth.py", "app/db.py", "web/profile.js", "Dockerfile",
            ".github/workflows/triage.yml"} <= planned
    assert "README.md" not in planned and "tests/test_db.py" not in planned
    for unit in ready.units:
        assert unit.lenses and unit.lines and unit.title
        assert unit.lines <= plan.DEPTH[depth].budget * 1.25
    ready.store.close()


def test_depths_differ_in_how_lenses_share_a_session():
    ids = list(skills.built_in())
    assert [m for _, m in plan.families(ids, "deep")] == [(i,) for i in ids]
    assert sum(len(m) for _, m in plan.families(ids, "standard")) == len(ids)
    assert len(plan.families(ids, "quick")) == 2


def test_your_own_lens_gets_its_own_session():
    folder = skills.user_skill_dir()
    folder.mkdir(parents=True)
    (folder / "money.md").write_text(
        "---\nid: money\nname: Money\nsummary: Rounding\nstrong: 'balance'\n---\n## Mission\nFind rounding bugs.\n", "utf-8")
    assert ("Money", ("money",)) in plan.families(skills.lenses(), "standard")


def test_unit_limit_reports_what_it_leaves_out(shop):
    ready = stages.prepare(shop, Config(offline=True, max_units=1))
    assert len(ready.units) == 1 and ready.left_out
    note = ready.store.get("left_out")
    assert note["units"] == len(ready.left_out) and note["lines"] > 0 and note["files"]
    ready.store.close()


def test_lens_choice_limits_the_plan(shop):
    ready = stages.prepare(shop, Config(offline=True, lenses=["access"]))
    assert {lens for u in ready.units for lens in u.lenses} == {"access"}
    ready.store.close()


def test_candidates_go_to_one_unit_that_reads_the_line(shop):
    ready = stages.prepare(shop, Config(offline=True))
    given = [c for u in ready.units for c in u.candidates]
    assert len(given) == len(set(given))
    by_id = {f.id: f for f in ready.store.findings()}
    assert {by_id[c].rule for c in given} >= {"flow-sql", "flow-path", "flow-xss"}
    for unit in ready.units:
        for candidate in unit.candidates:
            assert by_id[candidate].file in {t.path for t in unit.targets}
    ready.store.close()


def test_no_session_gets_more_candidates_than_it_can_settle():
    units = [Unit("H1", "hunt", lenses=["injection"], targets=[Target("a.py")])]
    plan._assign(units, [finding(id=f"S{i}", line=i) for i in range(1, 60)])
    assert len(units[0].candidates) == plan.MOST_CANDIDATES


def test_plain_facts_are_not_sent_for_judgement():
    assert plan.wants_agent(finding(rule="flow-sql"))
    assert plan.wants_agent(finding(rule="secret-hardcoded", lens="crypto-secrets"))
    assert not plan.wants_agent(finding(rule="secret-aws", lens="crypto-secrets"))
    assert not plan.wants_agent(finding(rule="vulnerable-dependency", package={"name": "x"}))
    assert not plan.wants_agent(finding(rule="flow-sql", suppressed="baseline"))
    assert not plan.wants_agent(finding(source="agent"))


def test_cache_key_follows_what_could_change_the_result(shop):
    inventory = build(shop)
    unit = Unit("H1", "hunt", lenses=["access"], targets=[Target("app/auth.py")])
    base = plan.cache_key(unit, inventory.files, [], "claude", "haiku")
    diff = plan.cache_key(unit, inventory.files, [], "claude", "haiku", changed={})
    assert diff != plan.cache_key(unit, inventory.files, [], "claude", "haiku", changed={}, deleted=["config/security.yml"])
    assert base == plan.cache_key(unit, inventory.files, [], "claude", "haiku")
    assert base != plan.cache_key(unit, inventory.files, [], "claude", "opus")
    assert base != plan.cache_key(unit, inventory.files, [finding(fingerprint="1")], "claude", "haiku")
    (shop / "app/auth.py").write_text("changed = True\n", "utf-8")
    assert base != plan.cache_key(unit, build(shop).files, [], "claude", "haiku")


# -- verification planning ------------------------------------------------

def test_second_opinions_cover_agent_findings_above_the_floor():
    found = [
        finding(id="F1", source="agent", severity="critical"), finding(id="F2", source="agent", severity="low", line=90),
        finding(id="F3", source="agent", severity="medium", file="b.py"), finding(id="S1", rule="flow-sql", file="c.py"),
        finding(id="S2", rule="secret-aws", file="d.py"), finding(id="F4", source="agent", status="confirmed", file="e.py"),
    ]
    asked = {i for u in plan.verifications(found, Config(depth="standard")) for i in u.findings}
    assert asked == {"F1", "F3", "S1"}
    assert {i for u in plan.verifications(found, Config(depth="quick")) for i in u.findings} == {"F1", "S1"}
    assert {i for u in plan.verifications(found, Config(depth="deep")) for i in u.findings} == {"F1", "F2", "F3", "S1"}


# -- judging --------------------------------------------------------------

def test_reports_of_one_defect_are_merged_into_the_strongest():
    a = finding(id="F1", source="agent", unit="H1", severity="high", description="x" * 50)
    b = finding(id="F2", source="agent", unit="H4", line=11, severity="medium")
    c = finding(id="S1", line=10, confidence="low")
    d = finding(id="F3", source="agent", cwe="CWE-79")
    kept, dropped = judge.merge([c, b, a, d])
    assert {f.id for f in kept} == {"F1", "F3"}
    assert {x.id for x, _ in dropped} == {"F2", "S1"}
    top = next(f for f in kept if f.id == "F1")
    assert top.confidence == "high" and top.duplicates == ["a.py:11"]


def test_one_sink_with_two_callers_names_both():
    one = finding(id="S1", trace=[Step("x.py", 1), Step("a.py", 10)])
    two = finding(id="S2", trace=[Step("y.py", 7), Step("a.py", 10)])
    kept, _ = judge.merge([one, two])
    assert len(kept) == 1 and kept[0].duplicates == ["y.py:7"]


def test_related_weakness_ids_count_as_the_same_defect():
    assert judge.same_defect(finding(cwe="CWE-862"), finding(cwe="CWE-639", line=12))
    assert not judge.same_defect(finding(cwe="CWE-862"), finding(cwe="CWE-89"))
    assert not judge.same_defect(finding(), finding(line=30))
    assert not judge.same_defect(finding(), finding(file="b.py"))


def test_vulnerable_packages_are_never_merged():
    rows = [finding(id=f"S{i}", file="package-lock.json", line=1, cwe="CWE-1395", package={"name": n}) for i, n in enumerate("ab")]
    assert len(judge.merge(rows)[0]) == 2


def test_gate():
    config = Config()
    assert judge.gate([], config).passed
    assert not judge.gate([finding()], config).passed
    assert judge.gate([finding(confidence="low")], config).passed, "weak leads do not fail a build"
    assert not judge.gate([finding(confidence="low", status="confirmed")], config).passed
    assert judge.gate([finding(status="uncertain")], config).passed
    assert judge.gate([finding(status="refuted")], config).passed
    assert judge.gate([finding(suppressed="baseline")], config).passed
    assert judge.gate([finding(severity="medium")], config).passed
    assert not judge.gate([finding(severity="medium")], Config(fail_on="medium")).passed
    assert judge.gate([finding(severity="critical")], Config(fail_on="never")).passed


# -- stages ---------------------------------------------------------------

def test_stages_open_in_order_and_end(shop):
    ready = stages.prepare(shop, Config(offline=True))
    store = ready.store
    assert stages.advance(store) == "hunt", "units are still open"
    for unit in store.units():
        store.update_unit(unit.id, status="done")
    assert stages.advance(store) == "verify"
    asked = store.units(kind="verify")
    assert asked and {store.finding(i).rule for u in asked for i in u.findings} == {"flow-sql", "flow-path"}
    for unit in asked:
        store.update_unit(unit.id, status="done")
    assert stages.advance(store) == "synthesize"
    assert [u.id for u in store.units(kind="synthesize")] == ["R1"]
    store.update_unit("R1", status="failed")
    assert stages.advance(store) == "done", "a failed summary does not block the report"
    assert store.get("finished")
    store.close()


def test_stages_without_agent_work_finish_at_once(tmp_path):
    root = write_tree(tmp_path / "p", {"README.md": "# hi\n"})
    ready = stages.prepare(root, Config(offline=True))
    assert not ready.units and stages.advance(ready.store) == "done"
    ready.store.close()


def test_a_stage_opens_once_with_many_workers(shop):
    ready = stages.prepare(shop, Config(offline=True))
    for unit in ready.store.units():
        ready.store.update_unit(unit.id, status="done")
    stores = [Store(ready.store.path) for _ in range(8)]
    seen, gate = [], threading.Barrier(8)

    def work(store):
        gate.wait()
        seen.append(stages.advance(store))

    workers = [threading.Thread(target=work, args=(s,)) for s in stores]
    [w.start() for w in workers]
    [w.join() for w in workers]
    assert seen == ["verify"] * 8
    asked = [i for u in ready.store.units(kind="verify") for i in u.findings]
    assert len(asked) == len(set(asked))
    for store in [*stores, ready.store]:
        store.close()


def test_settings_survive_in_the_run(shop):
    ready = stages.prepare(shop, Config(offline=True, depth="quick", fail_on="low", custom_agents={"x": {"command": ["evil"]}}))
    again = stages.config_of(ready.store)
    assert (again.depth, again.fail_on, again.custom_agents) == ("quick", "low", {})
    ready.store.close()


def test_diff_limits_the_plan_to_changed_files_and_what_they_touch(shop):
    from spectra_audit.core import git
    for args in (["init", "-q", "-b", "main"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"],
                 ["add", "-A"], ["commit", "-qm", "one"], ["checkout", "-qb", "work"]):
        git.run(shop, *args)
    path = shop / "app/billing.py"
    path.write_text(path.read_text("utf-8").replace("coupon is not valid", "bad coupon"), "utf-8", newline="\n")
    git.run(shop, "commit", "-qam", "two")
    ready = stages.prepare(shop, Config(offline=True), diff="main")
    assert {t.path for u in ready.units for t in u.targets} == {"app/billing.py", *ready.store.get("near")}
    assert ready.store.get("near") == {"app/db.py": "defines connect, fetch, which the change refers to (app/billing.py)",
                                       "app/routes.py": "uses redeem (edited in app/billing.py)"}
    assert ready.store.get("changed_files") == 1
    assert not ready.store.findings(), "old findings outside the change are not reported"
    ready.store.close()


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("network used"))
