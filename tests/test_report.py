"""Reports. Every field may hold text written by an attacker, because the audited code may be theirs."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from html.parser import HTMLParser

import pytest

from spectra_audit import brand
from spectra_audit import report as reports
from spectra_audit.audit import stages
from spectra_audit.core.config import Config
from spectra_audit.core.models import Finding, Step
from spectra_audit.report import document, html, load, markdown, pdf, render

EVIL = ('</script><script>alert(1)</script><img src=x onerror=alert(2)> ![p](http://evil.example/p.png) '
        '[click](javascript:alert(3)) \x1b[31mred\x1b[0m \u202egnp.exe | `tick` "quote" \'single\' @everyone https://evil.example')


@pytest.fixture
def run(shop):
    ready = stages.prepare(shop, Config(offline=True))
    ready.store.add_finding(Finding(
        title="Product search builds SQL from the query string", severity="critical", score=9.1, lens="injection",
        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", file="app/db.py", line=15, cwe="CWE-89", source="agent",
        agent="claude", unit="H1", symbol="find_products", code="    return fetch(...)", status="confirmed",
        verified_by="codex", verdict="Followed the term from the route to the database.",
        description="`find_products` joins the term into SQL. See also F2.", scenario="A visitor sends `' OR 1=1--`.",
        impact="Reads the database.", fix="Bind the term.", confidence="high", fingerprint="a" * 20,
        trace=[Step("app/routes.py", 15, "comes from the query string"), Step("app/db.py", 15, "joined into SQL")]))
    ready.store.add_finding(Finding(
        title=EVIL, severity="high", score=7.5, lens="client", file="web/profile.js", line=7, cwe="CWE-79", source="agent",
        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", description=EVIL, scenario=EVIL, impact=EVIL, fix=EVIL, verdict=EVIL,
        code="```\n</div>" + EVIL, symbol=EVIL, fingerprint="b" * 20, duplicates=[EVIL], references=["javascript:alert(4)", EVIL],
        trace=[Step("web/profile.js", 1, EVIL), Step("web/profile.js", 7, EVIL)]))
    ready.store.add_finding(Finding(title="Ruled out", severity="high", file="app/db.py", line=8, lens="injection", cwe="CWE-20",
                                    source="agent", status="refuted", verdict="The value is a constant."))
    ready.store.add_finding(Finding(title="Known", severity="high", file="app/db.py", line=2, lens="data", cwe="CWE-21",
                                    source="agent", suppressed="accepted until March"))
    ready.store.update_unit("H2", answers={
        "app/routes.py:16": "The same route once more.", "app/routes.py:30": "Said about a line inside the handler.",
        "app/routes.py:13": "Anybody. Nothing stops misuse, see F1.", "app/routes.py:19": EVIL, "app/db.py:4": "Found by the agent, `connect`."})
    ready.store.set("summary", {"overview": "The shop is small. " + EVIL, "priorities": ["Fix F1 " + EVIL], "chains": ["F1 feeds F2"],
                                "strengths": ["Orders of a user are filtered (app/routes.py)."]})
    yield ready
    ready.store.close()


def test_numbers_agree_everywhere(run):
    report = load(run.store, run.run_id)
    assert report.counts == {"critical": 2, "high": 2, "medium": 1, "low": 1, "info": 0}, "static twins are folded"
    data = json.loads(render(report, "json"))
    assert data["counts"] == report.counts and len(data["findings"]) == 6
    assert len(json.loads(render(report, "sarif"))["runs"][0]["results"]) == 6
    assert render(report, "html").count('<details class="finding"') == 6
    assert render(report, "md").count("\n### ") == 6
    assert [f["title"] for f in data["refuted"]] == ["Ruled out"] and data["suppressed"][0]["suppressed"] == "accepted until March"
    assert not data["gate"]["passed"]
    assert not report.complete, "no unit has run yet"


def test_entry_points_name_the_findings_behind_them(run):
    report = load(run.store, run.run_id)
    found = {e.place: e for e in report.entries}
    assert list(found) == ["app/db.py:4", "app/routes.py:13", "app/routes.py:19", "app/routes.py:28", "app/routes.py:34",
                           "app/routes.py:41", "app/routes.py:50"]
    assert found["app/routes.py:13"].findings == ["F1"] and not found["app/routes.py:19"].findings, "the trace leads there"
    assert found["app/routes.py:34"].findings == ["S3"] and not found["app/routes.py:41"].said
    assert found["app/routes.py:28"].said == "Said about a line inside the handler." and found["app/routes.py:28"].code
    assert json.loads(render(report, "json"))["entry_points"][1] == {
        "file": "app/routes.py", "line": 13, "code": '@app.get("/search")', "assessment": "Anybody. Nothing stops misuse, see F1.",
        "findings": ["F1"]}
    text = render(report, "md")
    assert '| `@app.get("/search")` `app/routes.py:13` | Anybody. Nothing stops misuse, see F1. | F1 |' in text
    assert '| `@app.get("/files")` `app/routes.py:34` | not answered | S3 |' in text
    assert '<td>Anybody. Nothing stops misuse, see <a href="#F1">F1</a>.</td><td><a href="#F1">F1</a></td>' in render(report, "html")


def test_a_defect_in_a_called_function_belongs_to_the_routes_that_call_it(shop):
    ready = stages.prepare(shop, Config(offline=True))
    common = {"severity": "medium", "source": "agent", "status": "open", "cwe": "CWE-362", "lens": "logic"}
    ready.store.add_finding(Finding(title="Race", file="app/billing.py", line=7, fingerprint="c" * 20, **common))
    ready.store.add_finding(Finding(title="Injection", file="app/db.py", line=15, fingerprint="d" * 20, **common,
                                    trace=[Step("app/routes.py", 15, "in"), Step("app/db.py", 11, "a helper that every route uses")]))
    ready.store.add_finding(Finding(title="Login", file="app/auth.py", line=17, fingerprint="e" * 20, **common))
    found = {e.line: sorted(i for i in e.findings if i[0] == "F") for e in load(ready.store, ready.run_id).entries}
    ready.store.close()
    assert found == {13: ["F2"], 19: ["F3"], 28: ["F3"], 34: ["F3"], 41: ["F3"], 50: ["F1", "F3"]}


# -- markdown -------------------------------------------------------------

def test_markdown_cannot_be_hijacked(run):
    text = render(load(run.store, run.run_id), "md")
    outside = re.sub(r"(?s)(`{3,}).*?\n\1", "", text)  # code blocks are inert
    outside = re.sub(r"(`+)[^`\n]+\1", "", outside)
    assert not re.search(r"(?<!\\)<", outside), "no tag survives"
    assert "@everyone" not in outside
    assert not re.search(r"(?<!\\)!\[|(?<!\\)\]\(", outside), "no image and no link survives"
    assert "https://evil" not in outside and "http://evil" not in outside, "no automatic link either"
    assert "\x1b" not in text and "\u202e" not in text
    for row in [r for r in text.splitlines() if r.startswith("| **")]:
        assert len(re.findall(r"(?<!\\)\|", row)) == 5, "a pipe in a title does not break the table"


def test_markdown_keeps_what_the_writer_meant():
    assert markdown.md("Use `a_b*c` here") == "Use `a_b*c` here"
    assert markdown.md("1. not a list\n- nor this") == "1\\. not a list\n\\- nor this".replace("1\\.", "\\1.")
    assert markdown.code("a`b") == "``a`b``" and markdown.code("`x`") == "`` `x` ``"
    assert markdown.md("AT&T &commat;everyone") == "AT&T &amp;commat;everyone", "a name for a character stays a name"
    assert markdown.code("a|b", table=True) == "`a\\|b`" and markdown.code("a|b") == "`a|b`"


def test_the_gate_names_what_it_left_alone(run):
    """A reader who sees a critical finding and a passing build has to learn why."""
    def change(number: str, **values) -> str:
        run.store.update_finding(number, **values)
        return markdown.gate(load(run.store, run.run_id))
    result = load(run.store, run.run_id)
    assert not result.gate.passed and markdown.gate(result) == f"{len(result.gate.blocking)} findings at high or above"
    for finding in result.findings[1:]:
        change(finding.id, suppressed="accepted")
    first = result.findings[0].id
    assert change(first, status="uncertain") == "1 finding at high or above does not count: 1 a second reviewer could not settle"
    assert change(first, status="open", confidence="low") == "1 finding at high or above does not count: 1 with too little confidence"
    assert change(first, severity="low") == "nothing at high or above"


def test_a_lead_that_was_played_down_keeps_what_the_scan_said(run):
    first = load(run.store, run.run_id).findings[0]
    first.lead = "critical"
    assert "Rated by the scan as" in "\n".join(markdown._finding(load(run.store, run.run_id), first))


# -- html -----------------------------------------------------------------

class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.stack: list[str] = []
        self.text: dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag not in ("meta", "br", "input", "path", "circle", "link", "img"):
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_endtag(self, tag):
        assert self.stack and self.stack[-1] == tag, f"</{tag}> closes {self.stack[-1:]}"
        self.stack.pop()

    def handle_data(self, data):
        for tag in ("script", "style"):
            if self.stack and self.stack[-1] == tag:
                self.text[tag] = self.text.get(tag, "") + data


def test_html_is_inert_and_well_formed(run):
    text = render(load(run.store, run.run_id), "html")
    page = Page()
    page.feed(text)
    assert not page.stack, "every tag is closed"
    names = [t for t, _ in page.tags]
    assert names.count("script") == 1 and "img" not in names and "iframe" not in names and "link" not in names
    for tag, attrs in page.tags:
        assert not any(a.startswith("on") or a == "style" for a in attrs), (tag, attrs)
        target = attrs.get("href", "") or attrs.get("src", "")
        assert not target or target.startswith(("#", "https://cwe.mitre.org/", "https://osv.dev/")), target
    policy = next(a["content"] for t, a in page.tags if a.get("http-equiv"))
    for tag, rule in (("script", "script-src"), ("style", "style-src")):
        digest = base64.b64encode(hashlib.sha256(page.text[tag].encode()).digest()).decode()
        assert f"{rule} 'sha256-{digest}'" in policy
    assert "default-src 'none'" in policy and "unsafe" not in policy
    assert "\x1b" not in text and "\u202e" not in text


def test_html_links_ids_and_shows_the_path(run):
    text = render(load(run.store, run.run_id), "html")
    assert '<a href="#F2">F2</a>' in text and 'id="F2"' in text
    assert "comes from the query string <small>app/routes.py:15</small><pre>term = request.args.get(&quot;q&quot;, &quot;&quot;)</pre>" in text
    assert '<div class="on"><span class="n">15</span><span>    return fetch(...)</span></div>' in text
    assert "https://cwe.mitre.org/data/definitions/89.html" in text


def test_reports_without_findings_do_not_claim_safety(tmp_path):
    (tmp_path / "a.md").write_text("# hi\n", "utf-8")
    ready = stages.prepare(tmp_path, Config(offline=True))
    stages.advance(ready.store)
    report = load(ready.store, ready.run_id)
    assert report.headline == "No findings."
    for kind in ("html", "md"):
        text = render(report, kind)
        assert "Static scan only" in text and "cannot prove" in text
    ready.store.close()


# -- sarif ----------------------------------------------------------------

def test_sarif_meets_what_code_scanning_needs(run):
    log = json.loads(render(load(run.store, run.run_id), "sarif"))
    assert log["version"] == "2.1.0" and log["$schema"].endswith("sarif-2.1.0.json")
    job = log["runs"][0]
    rules = job["tool"]["driver"]["rules"]
    assert len({r["id"] for r in rules}) == len(rules)
    for rule in rules:
        assert rule["shortDescription"]["text"] and rule["help"]["text"]
        assert len(rule["shortDescription"]["text"]) <= 1024
        if "security-severity" in rule["properties"]:
            assert 0 <= float(rule["properties"]["security-severity"]) <= 10
            assert "security" in rule["properties"]["tags"]
    for result in job["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in ("error", "warning", "note")
        assert result["partialFingerprints"]["primaryLocationLineHash"]
        place = result["locations"][0]["physicalLocation"]
        assert place["region"]["startLine"] >= 1 and ".." not in place["artifactLocation"]["uri"]
    first = next(r for r in job["results"] if r["properties"]["id"] == "F1")
    steps = first["codeFlows"][0]["threadFlows"][0]["locations"]
    assert [s["location"]["physicalLocation"]["region"]["startLine"] for s in steps] == [15, 15]


def test_sarif_keeps_the_severity_of_each_finding(run):
    job = json.loads(render(load(run.store, run.run_id), "sarif"))["runs"][0]
    for result in job["results"]:
        rule = job["tool"]["driver"]["rules"][result["ruleIndex"]]
        wanted = {"critical": 9.0, "high": 7.0, "medium": 4.0}.get(result["properties"]["severity"], 0.0)
        assert float(rule["properties"].get("security-severity", 10)) >= wanted


# -- files ----------------------------------------------------------------

def test_write_puts_reports_beside_the_run(run, shop):
    files = reports.write(shop, run.store)
    assert set(files) == {"md", "html", "json", "sarif"}
    assert all(p.stat().st_size > 1000 and p.parent.name == run.run_id for p in files.values())
    assert (shop / ".spectra/.gitignore").read_text("utf-8").endswith("*\n"), "never committed by accident"


def test_coverage_counts_what_was_served(run, shop):
    from spectra_audit.server.desk import Desk
    Desk(shop, run.store, unit_id="H1").read(["app/db.py", "app/routes.py:1-20"])
    report = load(run.store, run.run_id)
    injection = next(c for c in report.lenses if c.id == "injection")
    assert injection.read == 15 + 20 and injection.planned == 113
    assert (report.lines_read, report.files_read) == (35, 2)
    assert "35 of" in render(report, "md")


@pytest.mark.skipif(not pdf.browser(), reason="needs Chrome, Edge or Chromium")
def test_pdf(run, tmp_path, monkeypatch):
    monkeypatch.delenv("SPECTRA_BROWSER")
    report = load(run.store, run.run_id)
    target, problem = pdf.beside(report, tmp_path / "out")
    assert not problem and target.name.startswith("shop-audit-20") and target.suffix == ".pdf"
    data = target.read_bytes()
    assert data.startswith(b"%PDF-") and len(data) > 20_000


def test_no_browser_is_no_reason_to_fail(run, tmp_path):
    report = load(run.store, run.run_id)
    target, problem = pdf.beside(report, tmp_path)
    assert target is None and "needs Chrome" in problem
    report.name = "../a b/<c>"
    assert re.fullmatch(r"a-b-c-audit-[\d-]{10}\.pdf", pdf.file_name(report))


def test_the_printed_report_leaves_nothing_out(run):
    report = load(run.store, run.run_id)
    report.findings[0].duplicates = [f"app/x{n}.py:1" for n in range(30)]
    assert "app/x29.py:1" in document.render(report) and "app/x29.py:1" not in html.render(report)


def test_pdf_without_a_browser_says_what_to_do(run, tmp_path, monkeypatch):
    monkeypatch.setattr(pdf, "browser", lambda: "")
    with pytest.raises(pdf.PdfError, match="print the HTML report"):
        pdf.write(load(run.store, run.run_id), tmp_path / "x.pdf")


def test_code_marks_the_whole_range():
    finding = Finding(title="t", severity="low", file="a.py", line=4, end_line=5, lens="data", code="a\nb\nc")
    assert html._code(finding).count('class="on"') == 2


def test_a_raised_severity_is_explained_everywhere(run):
    from spectra_audit.report.markdown import raised
    vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    first = next(f for f in run.store.findings() if f.counts)
    run.store.update_finding(first.id, severity="high", score=6.5, cvss=vector, cwe="CWE-639", lens="access")
    report = load(run.store, run.run_id)
    why = "raised because any signed-in user gets past a permission check"
    assert f"**high** 6.5 ({why})" in render(report, "md") and why in render(report, "html")
    rules = json.loads(render(report, "sarif"))["runs"][0]
    assert "7.0" in {r["properties"].get("security-severity") for r in rules["tool"]["driver"]["rules"]}
    changed = next(f for f in report.findings if f.id == first.id)
    changed.severity = "medium"  # as a project may set it for itself
    assert raised(changed) == ""


# -- document -------------------------------------------------------------

def test_the_document_is_complete_and_inert(run):
    report = load(run.store, run.run_id)
    report.name = 'x"}</style><script>alert(1)</script>'
    text = document.render(report, {"summary": 3, report.findings[0].id: 7})
    assert "<script" not in text and "script-src" not in text and "default-src 'none'" in text
    assert text.count('<article class="finding') == len(report.findings)
    for finding in report.findings:
        assert f'id="{finding.id}"' in text and f'href="#{finding.id}"' in text
    assert '>Summary<span class="to">3</span>' in text and '<td class=num>7</td>' in text
    css = text[text.index("<style>"):text.index("</style>")]
    assert 'content:"x style script alert 1 script"' in css


def test_reports_use_only_the_six_colours_and_white(run):
    report = load(run.store, run.run_id)
    allowed = {hue.lower() for hue in brand.PALETTE} | {"#fff"}
    for text in (document.render(report), html.render(report)):
        style = text[text.index("<style>"):text.index("</style>")]
        drawing = " ".join(re.findall(r'(?:stroke|fill)="(#\w+)"', text))
        assert {hue.lower() for hue in re.findall(r"#[0-9a-fA-F]{3,8}\b", style + drawing)} <= allowed


def test_pages_are_read_from_a_pdf():
    data = (b"5 0 obj\n<</Type /Pages\n/Count 3\n/Kids [2 0 R 6 0 R]>>\nendobj\n6 0 obj\n<</Type /Pages\n/Parent 5 0 R\n"
            b"/Kids [3 0 R 4 0 R]>>\nendobj\n<</summary [3 0 R /XYZ 0 700 0]\n/F1 [4 0 R /XYZ 0 10 0]>>")
    assert pdf.starts(data) == {"summary": 2, "F1": 3}
    assert pdf.starts(b"%PDF-1.4 something else") == {}
