"""Whole audits with a stand-in agent: real processes, real MCP, no model."""

import os
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import write_tree

from spectra_audit.agents import run as sessions
from spectra_audit.agents.catalog import Custom
from spectra_audit.audit import cache, stages
from spectra_audit.audit.run import Audit, Worker
from spectra_audit.core import config
from spectra_audit.report import load

FAKE = Path(__file__).with_name("fake_agent.py")
SMALL = {
    "app.py": "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n\n@app.get('/run')\ndef run():\n"
              "    os.system('ping ' + request.args['host'])\n    return 'ok'\n",
}


@pytest.fixture(autouse=True)
def importable(monkeypatch):
    """The server is started with ``-P -m spectra_audit``, which needs the package on the path."""
    source = str(Path(__file__).parent.parent / "src")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, [source, os.environ.get("PYTHONPATH", "")])))


def worker(model: str = "good") -> Worker:
    return Worker(Custom("fake", {"name": "Fake", "command": [sys.executable, str(FAKE), "{config}", "{model}"]}), model)


def audit(root: Path, model: str = "good", depth: str = "quick", **options) -> tuple[Audit, stages.Prepared]:
    ready = stages.prepare(root, config.validate(config.Config(depth=depth, offline=True)))
    return Audit(ready.store, worker(model), **options), ready


def test_an_audit_from_start_to_report_and_again_from_the_cache(shop):
    work, ready = audit(shop, depth="standard", jobs=4)
    assert work.conduct() is None
    report = load(ready.store, ready.run_id)
    assert report.complete and report.reviewed
    assert {u.kind for u in report.units} == {"hunt", "verify", "synthesize"}
    assert all(u.status == "done" for u in report.units)
    assert report.lines_read == report.lines_in_scope > 0
    made_up = [f for f in report.findings if f.source == "agent"]
    assert made_up and all(f.status == "confirmed" and f.verified_by == "Fake (good)" for f in made_up)
    assert report.summary["by"] == "Fake (good)"
    assert report.usage["input_tokens"] == 100 * len(report.units) and report.usage["cached_tokens"] == 90 * len(report.units)

    # Nothing changed, so only the summary is written again, and the result is the same.
    again, second = audit(shop, depth="standard", jobs=4)
    assert again.conduct() is None
    repeat = load(second.store, second.run_id)
    assert [u.status for u in repeat.units if u.kind != "synthesize"] == ["cached"] * (len(report.units) - 1)
    assert {(f.fingerprint, f.status, f.severity) for f in repeat.findings} == \
        {(f.fingerprint, f.status, f.severity) for f in report.findings}
    assert (repeat.lines_read, repeat.counts, repeat.complete) == (report.lines_read, report.counts, True)

    # A change in one file, even one a session only looked at in passing, brings back the sessions that read it.
    unit = next(u for u in ready.store.units(kind="hunt") if u.lines)
    path = shop / unit.targets[0].path
    path.write_text(path.read_text("utf-8") + "\n\n", "utf-8")
    third = stages.prepare(shop, config.validate(config.Config(depth="standard", offline=True)))
    work = Audit(third.store, worker())
    states = {u.title: work._reused(u, work.hunter) for u in third.store.units(kind="hunt")}
    assert not states[unit.title] and any(states.values())


@pytest.mark.parametrize(("model", "reason", "said"), [
    ("login", "login", "Invalid API key"), ("limit", "limit", "usage limit"),
])
def test_an_agent_that_cannot_work_ends_the_audit_at_once(tmp_path, model, reason, said):
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, model)
    halt = work.conduct()
    assert (halt.reason, halt.agent) == (reason, "Fake") and said in halt.detail
    assert [u.status for u in ready.store.units()] == ["pending"] and ready.store.units()[0].attempts == 1
    report = load(ready.store, ready.run_id)
    assert not report.complete and report.findings  # the static results are still there


def test_an_agent_that_does_nothing_is_tried_twice_and_named(tmp_path):
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "lazy")
    assert work.conduct() is None
    unit = ready.store.units()[0]
    assert (unit.status, unit.attempts) == ("failed", 2)
    assert unit.note == "Fake ended without calling Spectra's tools."
    assert not load(ready.store, ready.run_id).complete


def test_a_safety_filter_is_named_as_the_reason(tmp_path):
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "filtered")
    assert work.conduct() is None
    unit = ready.store.units()[0]
    assert unit.status == "failed" and unit.note == (
        "The safety filter of Fake ended the session: This request appears to be violating our Usage Policy. "
        "Another model or agent may accept it.")


def test_one_failure_is_repaired_by_a_second_session(tmp_path):
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "flaky")
    assert work.conduct() is None
    unit = ready.store.units(kind="hunt")[0]
    assert (unit.status, unit.attempts, unit.usage["sessions"]) == ("done", 2, 2)


def test_a_reviewer_can_bring_back_what_the_first_one_dismissed(shop):
    work, ready = audit(shop, "contrary")
    assert work.conduct() is None
    found = {f.id: f for f in load(ready.store, ready.run_id).findings}
    assert found["S2"].status == found["S3"].status == "confirmed" and "S4" not in found
    assert {"S2", "S3"} <= {f.id for f in load(ready.store, ready.run_id).gate.blocking}


def test_failures_in_a_row_end_the_audit(tmp_path, monkeypatch):
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "crash", jobs=1)
    unit = ready.store.units()[0]
    for number in range(6):
        ready.store.add_unit(type(unit)("", "hunt", lenses=unit.lenses, targets=unit.targets, title=f"more {number}"))
    halt = work.conduct()
    assert halt.reason == "crash" and "3 sessions in a row failed" in halt.detail and "Segmentation fault" in halt.detail
    assert sum(u.status == "pending" for u in ready.store.units()) == 4


def test_a_busy_service_gets_time_and_then_ends_the_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("spectra_audit.audit.run.PATIENCE", (0.01, 0.01))
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "busy", jobs=1)
    unit = ready.store.units()[0]
    for number in range(3):
        ready.store.add_unit(type(unit)("", "hunt", lenses=unit.lenses, targets=unit.targets, title=f"more {number}"))
    assert work.conduct().reason == "busy"
    assert "The service behind Fake is not answering: 3 sessions in a row" in load(ready.store, ready.run_id).ended
    assert [u.status for u in ready.store.units()] == ["failed"] * 3 + ["pending"]
    assert ready.store.units()[0].attempts == 4  # two waits, two tries


def test_what_a_working_agent_writes_is_not_taken_for_an_error(tmp_path):
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "prose")
    assert work.conduct() is None
    assert (ready.store.units()[0].status, ready.store.units()[0].attempts) == ("failed", 2)


def test_a_session_that_runs_too_long_is_stopped(tmp_path):
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "hang", seconds=6)
    began = time.monotonic()
    assert work.conduct() is None
    assert time.monotonic() - began < 25
    unit = ready.store.units()[0]
    assert unit.status == "failed" and unit.attempts == 1 and "still working" in unit.note


def test_stopping_an_audit_leaves_nothing_running(tmp_path):
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "hang")
    thread = threading.Thread(target=work.conduct)
    thread.start()
    deadline = time.monotonic() + 30
    while not any(kind == "start" for *_, kind, _ in ready.store.events()) and time.monotonic() < deadline:
        time.sleep(0.1)
    work.stop.set()
    thread.join(20)
    assert not thread.is_alive() and work.halt.reason == "stopped"
    assert ready.store.units()[0].status == "pending"


def test_an_agent_that_does_not_exit_is_let_go_once_its_work_is_recorded(tmp_path, monkeypatch):
    monkeypatch.setattr(sessions, "LEAVE", 0.5)
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "linger")
    began = time.monotonic()
    assert work.conduct() is None
    assert time.monotonic() - began < 40
    assert ready.store.units(kind="hunt")[0].status == "done"
    assert ready.store.units(kind="hunt")[0].usage["output_tokens"] == 7


def test_a_unit_that_was_abandoned_is_not_cached(tmp_path):
    write_tree(tmp_path, SMALL)
    work, ready = audit(tmp_path, "early")
    assert work.conduct() is None
    assert ready.store.units()[0].status == "failed"
    assert ready.store.units()[0].note == "Fake stopped before it finished. What it reported is kept."
    assert not list(cache.folder().glob("hunt/*"))


def test_old_cache_entries_are_deleted():
    old, new = cache.folder() / "hunt/old.json", cache.folder() / "hunt/new.json"
    old.parent.mkdir(parents=True)
    for path in (old, new):
        path.write_text("{}", "utf-8")
    os.utime(old, (time.time() - 40 * 86400,) * 2)
    assert cache.prune() == 1 and new.exists() and not old.exists()
