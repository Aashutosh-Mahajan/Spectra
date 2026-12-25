"""The desk and its MCP server."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Literal

import pytest
from conftest import write_tree
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from spectra_audit.audit import stages
from spectra_audit.core.config import Config
from spectra_audit.core.models import Target, Unit
from spectra_audit.server.app import ROLES, Hub, as_meant, build
from spectra_audit.server.desk import Desk, Refusal
from spectra_audit.server.pager import Pager, cut, size

SQLI = {
    "title": "Product search builds SQL from the query string", "lens": "injection", "cwe": "CWE-89", "file": "app/db.py",
    "line": 15, "code": "    return fetch(\"SELECT id, name, price FROM products WHERE name LIKE '%\" + term + \"%'\")",
    "description": "`find_products` concatenates the search term into the statement, so the caller chooses the SQL.",
    "scenario": "A visitor opens /search?q=' UNION SELECT token,role,1 FROM sessions-- and reads every session token.",
    "impact": "Anyone can read and change the whole shop database.",
    "fix": "Bind the term: fetch('... LIKE ?', (f'%{term}%',)).",
    "trace": ["app/routes.py:15 - the search term comes from the query string", "app/db.py:15 - joined into the statement"],
    "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
}


@pytest.fixture
def ready(shop):
    prepared = stages.prepare(shop, Config(offline=True))
    yield prepared
    prepared.store.close()


@pytest.fixture
def hunter(shop, ready) -> Desk:
    desk = Desk(shop, ready.store, unit_id="H1", agent="test")
    desk.read(["app/db.py", "app/routes.py", "app/auth.py", "app/billing.py", "web/profile.js"])
    return desk


# -- assignment -----------------------------------------------------------

def test_assignment_holds_all_a_session_needs(shop, ready):
    text = Desk(shop, ready.store, unit_id="H1").next()
    for part in ("How to work", "# Assignment H1", "Uses: Flask", 'spectra_read(["app/auth.py"', "S2 [high] app/db.py:15",
                 "# Injection (lens id: injection)", "### python", "### javascript"):
        assert part in text, part
    assert "### ruby" not in text and "### go" not in text, "only the stacks in these files"
    assert len(text) < 28_000, "fits one reply of every client"


def test_known_facts_are_named_so_nobody_reports_them_again(shop, ready):
    text = Desk(shop, ready.store, unit_id="H4").next()
    known = text.split("## Already recorded")[1].split("# Lenses")[0]
    assert "triage.yml:7" in known


# -- reading --------------------------------------------------------------

def test_read_numbers_lines_and_counts_coverage(shop, ready):
    desk = Desk(shop, ready.store, unit_id="H1")
    text = desk.read(["app/db.py:4-6", "app/billing.py"])
    assert "=== app/db.py lines 4-6 of 15 ===\n4|def connect():\n5|    return" in text
    assert ready.store.coverage("H1") == {"app/db.py": [(4, 6)], "app/billing.py": [(1, 14)]}


def test_read_splits_what_is_too_long_and_loses_nothing(tmp_path):
    big = "\n".join(f"value_{i} = {i}  # {'x' * 60}" for i in range(1, 2001)) + "\n"
    root = write_tree(tmp_path / "p", {"big.py": big})
    ready = stages.prepare(root, Config(offline=True))
    ready.store.add_unit(Unit("H9", "hunt", ["logic"], [Target("big.py")]))
    desk = Desk(root, ready.store, unit_id="H9")
    ask, seen = ["big.py"], []
    for _ in range(20):
        text = desk.read(ask)
        assert len(text) < 30_000
        seen += [int(row.split("|")[0]) for row in text.splitlines() if row[:1].isdigit()]
        if "Next: spectra_read(" not in text:
            break
        ask = json.loads(text.split("Next: spectra_read(")[1].rstrip(")"))
    assert seen == list(range(1, 2001))
    assert desk._unread(ready.store.unit("H9")) == ([], 0)
    ready.store.close()


@pytest.mark.parametrize("path", [
    "../outside.txt", "..\\outside.txt", "/etc/passwd", "C:\\Windows\\win.ini", ".env", "app/../.env", ".ENV", ".git/config",
    ".env::$DATA", "keys/server.pem", ".spectra/runs",
])
def test_nothing_outside_the_audit_can_be_read(shop, path):
    (shop / ".env").write_text("TOKEN=1\n", "utf-8")
    (shop / "keys").mkdir()
    (shop / "keys/server.pem").write_text("x\n", "utf-8")
    (shop.parent / "outside.txt").write_text("secret\n", "utf-8")
    ready = stages.prepare(shop, Config(offline=True))
    desk = Desk(shop, ready.store, unit_id="H1")
    with pytest.raises(Refusal):
        desk.read([path])
    ready.store.close()


def test_credentials_never_reach_the_agent(tmp_path):
    key = "AKIA" + "Q3EGR7XJ4NZ5KW2P"
    root = write_tree(tmp_path / "p", {"app.py": f'import boto3\n\nclient = boto3.client("s3", aws_access_key_id="{key}")\n'})
    ready = stages.prepare(root, Config(offline=True))
    ready.store.add_unit(Unit("H9", "hunt", ["crypto-secrets"], [Target("app.py")]))
    desk = Desk(root, ready.store, unit_id="H9")
    shown = desk.next() + desk.read(["app.py"]) + desk.search("AKIA") + desk.trace("client")
    assert key not in shown and "app.py" in shown
    assert "3|client = boto3.client" in shown, "the rest of the line stays readable"
    ready.store.close()


def test_a_wrong_path_gets_a_suggestion(hunter):
    with pytest.raises(Refusal, match="Did you mean app/billing.py"):
        hunter.read(["src/billing.py"])
    assert "Did you mean" in hunter.read(["src/billing.py", "app/db.py"]), "one bad path does not spoil the others"


# -- searching and tracing ------------------------------------------------

def test_search(hunter):
    text = hunter.search(r"@app\.(get|post)")
    assert text.count("app/routes.py") == 1 and "  13: @app.get(\"/search\")" in text
    assert "No match" in hunter.search("does_not_exist", "app/**")
    assert "Showing 2 of" in hunter.search("def ", limit=2)
    for bad in ("(a+)+$", "(unclosed", "", "x" * 201):
        with pytest.raises(Refusal):
            hunter.search(bad)


def test_trace_shows_definition_calls_and_users(hunter):
    text = hunter.trace("find_products")
    assert "defined: find_products at app/db.py:14-15" in text
    assert "calls: fetch (app/db.py:8)" in text
    assert "app/routes.py:16 in search: return jsonify(db.find_products(term))" in text
    assert "No function named nothing_here" in hunter.trace("nothing_here")
    assert "app/billing.py:4-14" in hunter.trace("billing.redeem()")


# -- reporting ------------------------------------------------------------

def test_a_proven_finding_is_recorded_and_replaces_its_candidate(hunter):
    answer = hunter.report(**SQLI, candidate="S2")
    assert answer.startswith("Recorded F1: critical 9.1 at app/db.py:15")
    stored = hunter.store.finding("F1")
    assert (stored.symbol, stored.unit, stored.agent, stored.source) == ("find_products", "H1", "test", "agent")
    assert stored.rule == "flow-sql" and stored.fingerprint == hunter.store.finding("S2").fingerprint
    assert "S2" not in {f.id for f in hunter.store.findings()}, "the candidate is now part of F1"


def test_a_match_without_candidate_id_is_still_joined(hunter):
    hunter.report(**SQLI)
    assert "S2" not in {f.id for f in hunter.store.findings()}


def test_the_same_defect_is_recorded_once(hunter):
    hunter.report(**SQLI)
    again = hunter.report(**{**SQLI, "title": "SQL injection in find_products", "line": 14})
    assert "Already recorded as F1" in again
    assert len(hunter.store.findings(source="agent")) == 1


def test_wrong_line_numbers_are_corrected_from_the_quote(hunter):
    assert "app/db.py:15" in hunter.report(**{**SQLI, "line": 3})


def test_numbered_quotes_and_reformatted_quotes_match(hunter):
    code = '  15| return fetch("SELECT id, name,  price FROM products WHERE name LIKE \'%" + term + "%\'")'
    assert "Recorded" in hunter.report(**{**SQLI, "code": code})


@pytest.mark.parametrize(("change", "why"), [
    ({"code": "return db.execute(f'SELECT {term}')"}, "does not appear in app/db.py"),
    ({"code": "   \n"}, "Pass the offending lines"),
    ({"file": "app/nope.py"}, "not part of this audit"),
    ({"file": "../../etc/passwd"}, ""),
    ({"trace": []}, "path from input to effect"),
    ({"trace": ["app/routes.py:15 - in"]}, "path from input to effect"),
    ({"trace": ["somewhere in routes", "app/db.py:15 - out"]}, "path:line"),
    ({"trace": ["app/routes.py:999 - in", "app/db.py:15 - out"]}, "past the end"),
    ({"cvss_vector": ""}, "Severity is calculated from it"),
    ({"cvss_vector": "very bad"}, "Example: AV:N"),
    ({"cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}, "describes no impact"),
    ({"cwe": "sql injection"}, "CWE-89"),
    ({"scenario": "bad"}, "`scenario` is too short"),
    ({"candidate": "S99"}, "no candidate S99"),
])
def test_a_claim_without_evidence_is_refused(hunter, change, why):
    with pytest.raises(Refusal, match=None) as caught:
        hunter.report(**{**SQLI, **change})
    assert why in str(caught.value)
    assert not hunter.store.findings(source="agent")


def test_code_nobody_in_this_session_read_cannot_be_reported(shop, ready):
    Desk(shop, ready.store, unit_id="H2").read(["app/db.py"])
    desk = Desk(shop, ready.store, unit_id="H1")
    with pytest.raises(Refusal, match="have not read app/db.py:15"):
        desk.report(**SQLI)


def test_defects_without_an_attacker_need_no_vector(shop, ready):
    desk = Desk(shop, ready.store, unit_id="H3")
    desk.read(["app/billing.py"])
    claim = {
        "title": "Two redemptions at once pay a coupon twice", "lens": "reliability", "cwe": "CWE-362", "file": "app/billing.py",
        "line": 6, "code": 'rows = db.fetch("SELECT value, used FROM coupons WHERE code = ?", (code,))',
        "description": "The used flag is read, then written later without a lock, so two requests both see it unset.",
        "scenario": "A customer sends the same code twice in parallel; both requests pass the check before either writes.",
        "impact": "The coupon value is credited more than once.", "fix": "Update with WHERE used = 0 and check the row count.",
    }
    with pytest.raises(Refusal, match="`severity`"):
        desk.report(**claim)
    assert "Recorded F1: high at" in desk.report(**claim, severity="high")


def test_ignore_comments_and_baseline_apply_to_agent_findings(shop, ready):
    from spectra_audit.core import suppress
    desk = Desk(shop, ready.store, unit_id="H1")
    desk.read(["app/db.py", "app/routes.py"])
    desk.report(**SQLI)
    suppress.save_baseline(shop, [desk.store.finding("F1")])
    again = stages.prepare(shop, Config(offline=True))
    desk = Desk(shop, again.store, unit_id="H1")
    desk.read(["app/db.py", "app/routes.py"])
    desk.report(**SQLI)
    assert again.store.finding("F1").suppressed == "baseline"
    again.store.close()


XSS = {
    "title": "Greeting writes the nickname from the address into the page", "lens": "client", "cwe": "CWE-79",
    "file": "web/profile.js", "line": 7, "code": '  document.querySelector("#greeting").innerHTML = "Hello " + params.get("nick");',
    "description": "The nick parameter is joined into markup and assigned to innerHTML, so the browser runs what it contains.",
    "scenario": "A victim opens a link with ?nick=<img src=x onerror=...> and the script runs in their session.",
    "impact": "The attacker acts as the victim on this page.", "fix": "Assign to textContent instead.",
    "trace": ["web/profile.js:1 - query string", "web/profile.js:7 - assigned to innerHTML"],
}


def test_a_score_far_above_the_usual_is_questioned_once(hunter):
    claim = {**XSS, "cvss_vector": "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"}
    with pytest.raises(Refusal, match=r"9.3 is far above the usual 6.1"):
        hunter.report(**claim)
    assert "Recorded F1: critical 9.3" in hunter.report(**claim), "the agent may know better"


def test_the_usual_score_is_not_questioned(hunter):
    assert "Recorded F1: medium 6.1" in hunter.report(**XSS, cvss_vector="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")


def test_a_second_weakness_at_the_same_lines_must_be_another_defect(shop, ready):
    hunter = Desk(shop, ready.store, unit_id="H1", agent="one")
    other = Desk(shop, ready.store, unit_id="H3", agent="two")
    for desk in (hunter, other):
        desk.read(["app/db.py", "app/routes.py"])
    hunter.report(**SQLI)
    claim = {**SQLI, "title": "Search returns every column of a product", "lens": "data", "cwe": "CWE-213", "trace": [],
             "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}
    with pytest.raises(Refusal, match="F1 is already recorded for these lines"):
        other.report(**claim)
    assert "Recorded F2" in other.report(**claim, besides="F1")


@pytest.mark.parametrize("change", [{"cwe": "CWE-862"}, {"cwe": "CWE-639", "lens": "data"}, {"severity": "critical"}])
def test_harm_done_by_somebody_needs_a_vector(hunter, change):
    claim = {**XSS, "lens": "logic", "cwe": "CWE-840", "trace": [], "severity": "high", **change}
    with pytest.raises(Refusal, match="Pass `cvss`"):
        hunter.report(**claim)


# -- settling and finishing -----------------------------------------------

def test_done_asks_for_what_is_missing_then_gives_in(shop, ready):
    desk = Desk(shop, ready.store, unit_id="H1")
    desk.read(["app/db.py", "app/routes.py:1-20"])
    with pytest.raises(Refusal) as first:
        desk.done()
    assert '"app/routes.py:21-53"' in str(first.value) and '"app/auth.py:1-21"' in str(first.value)
    assert "Candidates without a decision: S2, S3, S4" in str(first.value)
    with pytest.raises(Refusal):
        desk.done()
    assert "complete" in desk.done(notes="ran out of budget")
    unit = ready.store.unit("H1")
    assert unit.status == "done" and unit.note.startswith("Closed early.") and "S2, S3, S4" in unit.note


def test_done_after_real_work(hunter):
    hunter.report(**SQLI, candidate="S2")
    for candidate in ("S3", "S4"):
        with pytest.raises(Refusal):
            hunter.dismiss(candidate, "fine")
        hunter.dismiss(candidate, "app/routes.py:37 is wrapped by a check in this test, so it is harmless")
    assert "Reply DONE" in hunter.done()
    assert hunter.store.finding("S3").status == "refuted"
    assert "already complete" in hunter.next() and "already complete" in hunter.done()


def test_every_entry_point_needs_an_answer(shop, ready):
    desk = Desk(shop, ready.store, unit_id="H2", agent="test")
    assert '- app/routes.py:19 @app.get("/orders/<int:order_id>")' in desk.next()
    desk.read([str(t) for t in ready.store.unit("H2").targets])
    with pytest.raises(Refusal) as first:
        desk.done(entry_points=[
            "app/routes.py:13 - anybody, the term goes into SQL unchecked", "2. `app/routes.py:20` - any signed-in customer, no owner check",
            "app/routes.py:28 - ok", "app/routes.py:41 - F3", "somewhere else", "app/nope.py:4 - this file does not exist at all"])
    assert "`entry_points`: app/routes.py:28, app/routes.py:34, app/routes.py:50." in str(first.value), "earlier answers are kept"
    with pytest.raises(Refusal, match="app/routes.py:50"):
        desk.done(entry_points=["app/routes.py:28 - only the caller's own orders", "app/routes.py:34 - any customer, name is joined to a path"])
    assert "Reply DONE" in desk.done(entry_points=["app/routes.py:50 - any customer, code can be used twice at once",
                                                   "app/auth.py:8 - every request, reads the session header"])
    unit = ready.store.unit("H2")
    assert unit.status == "done" and not unit.note and set(unit.answers) == {
        f"app/routes.py:{n}" for n in (13, 19, 28, 34, 41, 50)} | {"app/auth.py:8"}
    assert unit.answers["app/routes.py:19"] == "any signed-in customer, no owner check"


def test_only_the_session_that_was_asked_answers_for_entry_points(shop, ready):
    desk = Desk(shop, ready.store, unit_id="H1", agent="test")
    assert "Entry points to account for" not in desk.next()
    desk.read([str(t) for t in ready.store.unit("H1").targets])
    with pytest.raises(Refusal) as refused:
        desk.done(entry_points=["app/routes.py:13 - anybody, the term goes into SQL unchecked"])
    assert "entry_points" not in str(refused.value) and not ready.store.unit("H1").answers


def test_only_static_candidates_can_be_dismissed(hunter):
    hunter.report(**SQLI)
    with pytest.raises(Refusal):
        hunter.dismiss("F1", "I changed my mind about this one, it is fine")


def test_only_your_own_candidates_can_be_dismissed(shop, ready):
    desk = Desk(shop, ready.store, unit_id="H4", agent="one")
    desk.read([".github/workflows/triage.yml"])
    for lead in ("S1", "S2"):  # a plain fact, and a lead of another session
        assert lead not in ready.store.unit("H4").candidates
        with pytest.raises(Refusal, match="not one of your candidates"):
            desk.dismiss(lead, "It is already recorded and out of scope for this round.")
    assert ready.store.finding("S1").status == "open"


def test_a_serious_lead_is_only_dropped_when_two_reviewers_agree(shop, ready):
    hunter = Desk(shop, ready.store, unit_id="H1", agent="one")
    hunter.read(["app/db.py", "app/routes.py", "web/profile.js"])
    for lead in ("S2", "S3", "S4"):
        hunter.dismiss(lead, "app/db.py:10 passes the arguments apart from the statement, so nothing can be injected")
    for unit in ready.store.units():
        ready.store.update_unit(unit.id, status="done")
    assert stages.advance(ready.store) == "verify"
    assert [ready.store.finding(i).status for i in ("S2", "S3", "S4")] == ["open", "open", "refuted"], "S4 is only medium"
    (unit,) = ready.store.units(kind="verify")
    desk = Desk(shop, ready.store, unit_id=unit.id, agent="two")
    text = desk.next()
    assert "A first reviewer dismissed this" in text and "app/db.py:10 passes the arguments apart" in text
    desk.read(["app/db.py", "app/routes.py"])
    desk.verdict("S2", "confirmed", "The term is joined into the statement before fetch sees it, so binding never applies to it.",
                 ["app/db.py:15 - joined"], "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    desk.verdict("S3", "refuted", "In this test the path is said to be checked, which is enough for the stand-in reviewer.",
                 ["app/routes.py:38 - the call"])
    desk.done()
    assert stages.advance(ready.store) == "synthesize"
    found = {f.id: f for f in stages.final_findings(ready.store)}
    assert (found["S2"].status, found["S2"].severity, found["S2"].counts) == ("confirmed", "high", True)
    assert (found["S3"].status, found["S3"].verified_by) == ("refuted", "two")


def verifier(shop, ready) -> Desk:
    hunter = Desk(shop, ready.store, unit_id="H1", agent="one")
    hunter.read(["app/db.py", "app/routes.py"])
    hunter.report(**SQLI, candidate="S2")
    for unit in ready.store.units():
        ready.store.update_unit(unit.id, status="done")
    assert stages.advance(ready.store) == "verify"
    unit = next(u for u in ready.store.units(kind="verify") if "F1" in u.findings)
    return Desk(shop, ready.store, unit_id=unit.id, agent="two")


def test_second_opinion_needs_its_own_reading(shop, ready):
    desk = verifier(shop, ready)
    text = desk.next()
    assert "try to refute" in text.lower() or "refute" in text
    assert "### F1 [critical]" in text and "Trace:" in text
    reason = "The term from the query string is concatenated and fetch runs it unchanged; there is no validation."
    with pytest.raises(Refusal, match="have not read app/db.py:15"):
        desk.verdict("F1", "confirmed", reason, ["app/db.py:15 - concatenation"])
    desk.read(["app/db.py", "app/routes.py"])
    with pytest.raises(Refusal, match="evidence"):
        desk.verdict("F1", "confirmed", reason, [])
    answer = desk.verdict("F1", "confirmed", reason, ["app/db.py:15 - concatenation"],
                          "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N")
    assert "F1 is confirmed (high)" in answer
    stored = desk.store.finding("F1")
    assert (stored.status, stored.verified_by, stored.confidence, stored.score) == ("confirmed", "two", "high", 8.1)
    with pytest.raises(Refusal, match="not in your assignment"):
        desk.verdict("S1", "refuted", reason, ["app/db.py:15 - x"])


def test_a_defect_that_was_reported_twice_is_folded(shop, ready):
    hunter = Desk(shop, ready.store, unit_id="H1", agent="one")
    hunter.read(["app/db.py", "app/routes.py"])
    hunter.report(**SQLI, candidate="S2")
    hunter.report(**{**SQLI, "title": "Search hands the raw term to the database layer", "cwe": "CWE-20", "file": "app/routes.py",
                     "line": 16, "code": "    return jsonify(db.find_products(term))"})
    for unit in ready.store.units():
        ready.store.update_unit(unit.id, status="done")
    stages.advance(ready.store)
    (unit,) = ready.store.units(kind="verify")
    desk = Desk(shop, ready.store, unit_id=unit.id, agent="two")
    desk.read(["app/db.py", "app/routes.py"])
    reason, proof = "Binding the term in find_products removes both, there is one cause.", ["app/db.py:15 - joined"]
    for wrong in ("F2", "F9", "nothing"):
        with pytest.raises(Refusal, match="no other finding"):
            desk.verdict("F2", "confirmed", reason, proof, same_as=wrong)
    with pytest.raises(Refusal, match="recorded twice"):
        desk.verdict("F2", "refuted", reason, proof, same_as="F1")
    assert "F2 is folded into F1. Still open: F1" in desk.verdict("F2", "confirmed", reason, proof, same_as="f1")
    desk.verdict("F1", "confirmed", reason, proof)
    assert "F2" not in {f.id for f in ready.store.findings()} and ready.store.finding("F1").duplicates == ["app/routes.py:16"]


def test_a_reviewer_corrects_severity_with_and_without_a_vector(shop, ready):
    hunter = Desk(shop, ready.store, unit_id="H1", agent="one")
    hunter.read(["app/db.py", "app/routes.py", "app/billing.py"])
    hunter.report(**SQLI)
    hunter.report(**{**SQLI, "title": "Balance is written without a transaction", "lens": "reliability", "cwe": "CWE-662", "trace": [],
                     "file": "app/billing.py", "line": 11, "code": "    with db.connect() as conn:", "cvss_vector": ""}, severity="high")
    for unit in ready.store.units():
        ready.store.update_unit(unit.id, status="done")
    stages.advance(ready.store)
    (unit,) = ready.store.units(kind="verify")
    desk = Desk(shop, ready.store, unit_id=unit.id, agent="two")
    desk.read(["app/db.py", "app/billing.py"])
    reason = "Followed the call from the route to the two updates and looked at what happens in between."
    with pytest.raises(Refusal, match="rated by its vector"):
        desk.verdict("F1", "confirmed", reason, ["app/db.py:15 - joined"], severity="medium")
    assert "F1 is confirmed (critical)" in desk.verdict("F1", "confirmed", reason, ["app/db.py:15 - joined"], severity="critical")
    assert "F2 is confirmed (medium)" in desk.verdict("F2", "confirmed", reason, ["app/billing.py:11 - updates"], severity="medium")


def test_a_reviewer_who_plays_a_defect_down_is_asked_why(shop, ready):
    desk = verifier(shop, ready)
    desk.read(["app/db.py", "app/routes.py"])
    reason, proof = "Only the rows of this query are said to be readable, so little is lost in this case.", ["app/db.py:15 - joined"]
    with pytest.raises(Refusal, match="6.5 is below the usual 7.5 .* say in `reason`"):
        desk.verdict("F1", "confirmed", reason, proof, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N")
    assert desk.store.finding("F1").status == "open", "nothing was recorded"
    assert "F1 is confirmed (high)" in desk.verdict("F1", "confirmed", reason, proof, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")


def test_summary_only_names_real_findings(shop, ready):
    ready.store.add_unit(Unit("R1", "synthesize"))
    desk = Desk(shop, ready.store, unit_id="R1")
    overview = "The shop is a small Flask service. " * 6
    with pytest.raises(Refusal, match="F77 is not a finding"):
        desk.summary(overview, ["Fix F77 first"], [], [])
    with pytest.raises(Refusal, match="at least two"):
        desk.summary(overview, ["Fix S2 first"], ["S2 alone"], [])
    with pytest.raises(Refusal, match="summary is missing"):
        desk.done()
    desk.summary(overview, ["Fix S2 first"], ["S2 gives S3 its input"], ["Order lists are filtered by user"])
    assert "Reply DONE" in desk.done()


# -- the interactive audit ------------------------------------------------

def interactive(shop) -> Hub:
    hub = Hub(shop, agent="editor")
    assert "Call spectra_next now" in hub.start(".", "", [], "")
    return hub


def finish(desk: Desk, worker: str = "main") -> str:
    """Drive the audit the way a patient agent would."""
    for _ in range(40):
        text = desk.next(worker)
        if "The audit is complete" in text:
            return text
        unit = next(u for u in desk._held() if u.session == f"ui:{worker}")
        if unit.targets:
            desk.read([str(t) for t in unit.targets])
        for candidate in unit.candidates:
            desk.dismiss(candidate, "harmless in this test because nothing here is deployed")
        for finding in unit.findings if unit.kind == "verify" else ():
            target = desk.store.finding(finding)
            desk.read([target.file])
            desk.verdict(finding, "confirmed", "Followed the value from the entry point to the operation, nothing stops it.",
                         [f"{target.file}:{target.line} - the operation"])
        if unit.kind == "synthesize":
            desk.summary("The shop is a small Flask service with a few serious holes. " * 4, ["Fix S1 first"], [], [])
        desk.done(unit.id, "checked", [f"{e.file}:{e.line} - anybody, in this test" for e in unit.entries])
    raise AssertionError("the audit never ended")


def test_a_whole_audit_from_inside_an_editor(shop):
    hub = interactive(shop)
    desk = hub.desk()
    text = finish(desk)
    assert "report.html" in text and "critical" in text
    reports = list((shop / ".spectra/reports").rglob("report.*"))
    assert {p.suffix for p in reports} == {".md", ".html", ".json", ".sarif"}
    assert {u.status for u in desk.store.units()} == {"done"}
    assert "The audit is complete" in desk.next(), "asking again repeats the result"
    desk.store.close()


def test_role_text_is_sent_once_per_worker(shop):
    desk = interactive(shop).desk()
    first = desk.next()
    unit = desk._held()[0]
    assert desk.next().count("How to work") <= 1 and desk._held()[0].id == unit.id, "the same unit until it is done"
    desk.read([str(t) for t in unit.targets])
    for candidate in unit.candidates:
        desk.dismiss(candidate, "harmless in this test because nothing here is deployed")
    desk.done()
    second = desk.next()
    assert "How to work" in first and "How to work" not in second
    desk.store.close()


def test_workers_share_an_audit_and_a_restart_loses_nothing(shop):
    hub = interactive(shop)
    desk = hub.desk()
    desk.next("a")
    desk.next("b")
    held = {u.session: u.id for u in desk._held()}
    assert len(set(held.values())) == 2
    restarted = Hub(shop).desk()
    assert held["ui:a"] in restarted.next("a")
    restarted.store.close()
    desk.store.close()


def test_an_audit_started_by_the_command_is_not_taken_over(shop, ready):
    with pytest.raises(Refusal, match="spectra_start"):
        Hub(shop).desk().next()
    assert "S1 [critical" in Hub(shop).desk().findings(), "its results can still be read"


def test_only_projects_can_be_audited(tmp_path, monkeypatch):
    from spectra_audit.server.app import project_root
    home = tmp_path / "home"
    (home / "work" / "repo" / ".git").mkdir(parents=True)
    (home / "docs").mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    assert project_root("", home / "work" / "repo") == (home / "work" / "repo").resolve()
    assert project_root("repo", home / "work")
    assert project_root("work/repo", home)
    for path, cwd in ((".", home), ("..", home / "work"), ("/", home), ("../docs", home / "work"), ("nope", home / "work")):
        with pytest.raises(Refusal):
            project_root(path, cwd)


# -- long replies ---------------------------------------------------------

@pytest.mark.parametrize("text", [
    "\n\n".join(f"Paragraph {i}: " + "words " * 60 for i in range(60)), "\n".join(f"{i}|row" for i in range(4000)),
    "x" * 9_000, "ä€😀" * 2_000, "short",
])
def test_every_part_fits_and_nothing_is_lost(text):
    pager = Pager(3_000)
    part, parts = pager.fit(text), []
    while (at := part.rfind("\n\n[This reply goes on")) >= 0:
        assert size(part) <= 3_000
        parts.append(part[:at])
        part = pager.more(part[at:].split('ticket "')[1].split('"')[0])
    parts.append(part)
    assert size(part) <= 3_000 and "".join("".join(parts).split()) == "".join(text.split())
    assert not pager.waiting("reply")


def test_replies_are_cut_between_paragraphs_and_tickets_are_for_one_use():
    head, rest = cut("a" * 700 + "\n\n" + "b" * 700, 1_000)
    assert (len(head), rest) == (700, "b" * 700)
    pager = Pager(2_000)
    assert "1 more part." in pager.fit("a\n" * 1_500, "assignment") and pager.waiting("assignment") == "p1"
    assert pager.more(" p1 ") and pager.more("p1") == "" == pager.more("p9") == pager.waiting("assignment")


def test_an_agent_with_a_small_limit_still_gets_the_whole_assignment(shop, ready):
    whole = Desk(shop, ready.store, unit_id="H1").next()
    server = build(Hub(shop, Desk(shop, ready.store, unit_id="H1"), limit=4_000), "hunt")
    _, first = call(server, ("spectra_next", {}), ("spectra_done", {}), ("spectra_more", {"ticket": "p99"}))
    assert "[This assignment goes on:" in first[0][0] and 'spectra_more with ticket "p1"' in first[0][0]
    assert first[1][1] and 'You have not seen your whole assignment. Call spectra_more with ticket "p1" first.' in first[1][0]
    assert first[2][1] and "nothing left" in first[2][0]
    text, number = first[0][0], 1
    parts = []
    while "[This assignment goes on:" in text:
        assert size(text) <= 4_000
        parts.append(text.split("\n\n[This assignment goes on:")[0])
        text = call(server, ("spectra_more", {"ticket": f"p{number}"}))[1][0][0]
        number += 1
    assert "".join("".join([*parts, text]).split()) == "".join(whole.split())
    files = ["app/routes.py", "app/db.py", "app/auth.py", "app/billing.py", "web/profile.js"]
    _, ((read, refused),) = call(build(Hub(shop, Desk(shop, ready.store, unit_id="H1"), limit=2_500), "hunt"),
                                 ("spectra_read", {"targets": files}))
    assert not refused and size(read) <= 2_500 and "Not everything fits in one reply. Next: spectra_read([" in read
    assert "goes on" not in read, "reading has its own way to continue"


# -- the protocol ---------------------------------------------------------

def call(server, *calls):
    async def talk():
        async with Client(server, raise_exceptions=True) as client:
            tools = {t.name: t for t in (await client.list_tools()).tools}
            answers = [await client.call_tool(name, args) for name, args in calls]
            return tools, [("".join(c.text for c in a.content), a.is_error) for a in answers]
    return asyncio.run(talk())


@pytest.mark.parametrize("role", list(ROLES))
def test_each_role_sees_only_its_tools(shop, ready, role):
    tools, _ = call(build(Hub(shop, Desk(shop, ready.store, unit_id="H1")), role))
    assert set(tools) == {f"spectra_{name}" for name in ROLES[role]}
    for tool in tools.values():
        assert tool.description and tool.annotations is not None and tool.output_schema is None
        assert tool.annotations.destructive_hint in (False, None)
        for name, prop in tool.input_schema.get("properties", {}).items():
            assert "anyOf" not in prop, f"{tool.name}.{name} confuses some clients"
        assert "$ref" not in json.dumps(tool.input_schema), "some clients cannot follow references"


def test_calls_and_refusals_over_the_protocol(shop, ready):
    server = build(Hub(shop, Desk(shop, ready.store, unit_id="H1")), "hunt")
    claim = {k: v for k, v in SQLI.items() if k != "cvss_vector"} | {"cvss": SQLI["cvss_vector"]}
    _, answers = call(
        server, ("spectra_next", {}), ("spectra_report", {"defects": [claim]}),
        ("spectra_read", {"targets": ["app/db.py", "app/routes.py"]}), ("spectra_report", {"defects": [claim]}), ("spectra_done", {}))
    assert "# Assignment H1" in answers[0][0]
    assert answers[1][1] and "You have not read app/db.py:15" in answers[1][0], "the agent sees why"
    assert not answers[3][1] and "Recorded F1" in answers[3][0]
    assert answers[4][1] and "Not read yet" in answers[4][0]


def test_several_defects_in_one_call(shop, ready):
    server = build(Hub(shop, Desk(shop, ready.store, unit_id="H1")), "hunt")
    claim = {k: v for k, v in SQLI.items() if k != "cvss_vector"} | {"cvss": SQLI["cvss_vector"]}
    wrong = claim | {"code": "this line does not exist", "title": "Something else entirely"}
    tools, (_, none, some, both, bare) = call(
        server, ("spectra_read", {"targets": ["app/db.py", "app/routes.py"]}),
        ("spectra_report", {"defects": [wrong, wrong]}), ("spectra_report", {"defects": [wrong, claim, wrong]}),
        ("spectra_report", {"defects": []}), ("spectra_report", claim))
    assert none[1] and "Nothing was recorded" in none[0]
    assert not some[1] and "1. NOT RECORDED" in some[0] and "2. Recorded F1" in some[0]
    assert "Correct number 1, 3 and send only those again. The others are recorded." in some[0]
    assert both[1] and bare[1] and len([f for f in ready.store.findings() if f.source == "agent"]) == 1
    fields = tools["spectra_report"].input_schema["properties"]["defects"]["items"]
    assert {"title", "cwe", "file", "line", "code"} <= set(fields["required"]) and "unit" not in fields["properties"]
    spilled = claim | {"fix": claim["fix"] + '</fix>\n<parameter name="cvss">AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}
    _, ((text, failed),) = call(server, ("spectra_report", {"defects": [{k: v for k, v in spilled.items() if k != "cvss"}]}))
    assert failed and "`cvss` arrived inside the text of `fix`" in text


def test_parameters_written_into_the_text_of_another_are_put_back(shop, ready):
    server = build(Hub(shop, Desk(shop, ready.store)), "synthesize")
    overview = "The shop is small and in poor shape, because several routes trust what the caller sends without any check. " \
               "The search builds SQL from input, and a workflow runs text that outsiders write."
    _, (saved, wrong) = call(
        server, ("spectra_summary", {"overview": overview + '</overview>\n<parameter name="chains">["S1 then S2: both together"]</chains>\n'
                                     '<parameter name="strengths">Sessions are checked in app/auth.py', "priorities": ["Fix S1"]}),
        ("spectra_summary", {"overview": overview + '</overview>\n<parameter name="chains">["S1 alone"]', "priorities": ["Fix S1"]}))
    assert not saved[1] and ready.store.get("summary") | {"by": ""} == {
        "overview": overview, "priorities": ["Fix S1"], "chains": ["S1 then S2: both together"],
        "strengths": ["Sessions are checked in app/auth.py"], "by": ""}
    assert wrong[1] and "at least two finding ids" in wrong[0], "they are checked like any other"


@pytest.mark.parametrize(("given", "meant"), [
    ({"text": "a</text>"}, {"text": "a"}),
    ({"text": 'a</parameter>\n<parameter name="line">40'}, {"text": "a", "line": 40}),
    ({"text": 'a\n<parameter name="level">high</level>'}, {"text": "a", "level": "high"}),
    ({"text": 'a</text><parameter name="level">huge'}, None),
    ({"text": 'Prompts hold <parameter name="line"> as text'}, {"text": 'Prompts hold <parameter name="line"> as text'}),
    ({"code": 'a</code>\n<parameter name="line">4'}, {"code": 'a</code>\n<parameter name="line">4'}),
    ({"text": 'a</text><parameter name="other">b'}, {"text": 'a</text><parameter name="other">b'}),
    ({"text": 'if a < b: "</p><parameter name="line">9"', "line": 7}, {"text": 'if a < b: "</p><parameter name="line">9"', "line": 7}),
])
def test_only_what_was_left_out_is_taken_from_a_text(given, meant):
    def tool(text: str = "", code: str = "", line: int = 0, level: Literal["", "high"] = ""): ...
    whole = {"text": "", "code": "", "line": 0, "level": ""}
    if meant is None:
        with pytest.raises(Refusal, match="`level` arrived inside"):
            as_meant(tool, whole | given)
    else:
        assert as_meant(tool, whole | given) == whole | meant


def test_interactive_server_offers_prompts(shop):
    async def talk():
        async with Client(build(Hub(shop))) as client:
            names = {p.name for p in (await client.list_prompts()).prompts}
            text = (await client.get_prompt("review", {"base": "develop"})).messages[0].content.text
            return names, text
    names, text = asyncio.run(talk())
    assert names == {"audit", "review"} and "develop" in text


def test_scan_and_skill_tools(shop):
    _, answers = call(build(Hub(shop)), ("spectra_scan", {}), ("spectra_skill", {}), ("spectra_skill", {"lens": "access"}),
                      ("spectra_skill", {"lens": "nope"}), ("spectra_findings", {"finding": "S1"}), ("spectra_status", {}))
    assert "nobody has reviewed them" in answers[0][0] and "app/db.py:15" in answers[0][0]
    assert "injection:" in answers[1][0] and "## Procedure" in answers[2][0]
    assert answers[3][1] and "### S1" in answers[4][0] and "Stage: done" in answers[5][0]


def test_over_standard_input_and_output(shop, ready):
    """The command agents are configured with, talked to the way they talk to it."""
    src = str(Path(__file__).parents[1] / "src")
    code = "import sys; sys.path.insert(0, sys.argv.pop(1)); from spectra_audit.server.app import serve; serve(*sys.argv[1:])"
    params = StdioServerParameters(
        command=sys.executable, args=["-c", code, src, str(ready.store.path), "H1", "test"], cwd=str(shop.parent),
        env={k: v for k, v in os.environ.items() if k in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "SPECTRA_HOME")})

    async def talk(mode):
        async with Client(params, mode=mode) as client:
            answer = await client.call_tool("spectra_next", {})
            return "".join(c.text for c in answer.content)
    assert "# Assignment H1" in asyncio.run(talk("legacy"))
