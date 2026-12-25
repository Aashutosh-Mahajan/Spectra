"""The scan runner: files in, settled findings out."""

import json
import subprocess
import textwrap

import pytest

from spectra_audit.core.config import Config
from spectra_audit.core.inventory import build
from spectra_audit.core.suppress import save_baseline
from spectra_audit.engine import scan
from spectra_audit.engine.scan import catalog, embedded, run
from spectra_audit.engine.syntax import outline_by_text


@pytest.fixture
def project(tmp_path):
    def make(files):
        for name, body in files.items():
            target = tmp_path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(textwrap.dedent(body), "utf-8")
        return tmp_path
    return make


def rules(root, changed=None, **settings):
    config = Config(offline=True, **settings)
    return [(f.rule, f.location, f.suppressed) for f in run(build(root), config, changed).findings]


APP = """\
    import requests
    from flask import Flask, request
    app = Flask(__name__)

    @app.route("/u")
    def user():
        name = request.args["name"]
        return db.execute(f"SELECT * FROM users WHERE name = '{name}'")

    def ping():
        requests.get("https://a.example.com")
        requests.get("https://b.example.com")
"""


def test_flow_and_patterns_together(project):
    root = project({"app.py": APP})
    assert rules(root) == [("flow-sql", "app.py:8", ""), ("py-http-no-timeout", "app.py:11", "")]
    result = run(build(root), Config(offline=True))
    slow = next(f for f in result.findings if f.rule == "py-http-no-timeout")
    assert slow.duplicates == ["app.py:12"] and slow.symbol == "ping"
    assert {s.label for s in result.symbols} == {"user", "ping"}


def test_a_new_defect_is_not_crowded_out_by_old_ones(project, monkeypatch):
    monkeypatch.setattr(scan, "MOST_IN_A_FILE", 3)
    old = "".join(f"def old{n}():\n    q = request.args['q']\n    os.system('a' + q)\n\n\n" for n in range(6))
    new = "def new():\n    requests.get('https://a.example.com')\n"
    root = project({"app.py": f"import os\nimport requests\nfrom flask import request\n\n\n{old}{new}"})
    whole = run(build(root), Config(offline=True))
    assert len(whole.findings) == 3 and any("The 3 most serious are listed" in note for note in whole.notes)
    line = (root / "app.py").read_text("utf-8").split("\n").index("def new():") + 1
    part = run(build(root), Config(offline=True), {"app.py": [(line, line + 1)]})
    assert "py-http-no-timeout" in {f.rule for f in part.findings}


@pytest.mark.parametrize("head", [
    "Pool::Pool(int size) : base(size), left(size)", "Pool::Pool(int size)\n    : base(size)\n    , left(size)",
    "Pool::Pool(int size) :\n    base(size),\n    left(size)", "void Pool::Pool(int size) noexcept(true)",
    "static void Pool(int size) __attribute__((noinline))", "void Pool(int size) throw(std::bad_alloc)", "int Pool(int size) const noexcept",
    "Pool::Pool(Pool&& o) noexcept : data_(o.data_), n(0)", "Pool::Pool(int a) : x{a}, y(a)", "Pool::Pool(int a) : x(a), y{a, 1}",
    "Pool::Pool(int a) : Base<int, long>(a)", "Pool::Pool(int a) noexcept(true)\n  : x{std::move(a)}\n  , y{}",
])
def test_c_functions_with_something_between_parameters_and_body(head):
    text = f"int before(void) {{\n    if (a) {{ b(); }}\n    return 1;\n}}\n\n{head} {{\n    while (c(d)) {{ e(); }}\n}}\n"
    assert [f.name for f in outline_by_text("a.cc", "cpp", text)] == ["before", "Pool"]


def test_tests_are_not_searched_for_flows(project):
    assert rules(project({"tests/test_app.py": APP})) == []


def test_flow_wins_over_a_pattern_on_the_same_line(project):
    root = project({"run.py": """\
        import subprocess, sys
        from flask import request
        def go():
            subprocess.run("ls " + request.args["d"], shell=True)
    """})
    assert rules(root) == [("flow-command", "run.py:4", "")]


def test_inline_ignore_and_baseline(project):
    root = project({"a.py": """\
        import requests
        requests.get(u, verify=False, timeout=3)  # spectra: ignore[py-tls-verify-off] internal test server
        requests.post(u, verify=False, timeout=3)
    """})
    assert rules(root) == [("py-tls-verify-off", "a.py:2", "internal test server"), ("py-tls-verify-off", "a.py:3", "")]
    save_baseline(root, run(build(root), Config(offline=True)).findings)
    assert [s for _, _, s in rules(root)] == ["internal test server", "baseline"]
    # Moving the line keeps the identity.
    (root / "a.py").write_text("\n\n" + (root / "a.py").read_text("utf-8"), "utf-8")
    assert [s for _, _, s in rules(root)] == ["internal test server", "baseline"]


def test_rule_settings(project):
    root = project({"a.py": "x = requests.get(u, verify=False)\n"})
    assert rules(root, disabled_rules=["py-*"]) == []
    found = run(build(root), Config(offline=True, rule_severity={"py-tls-verify-off": "info"})).findings
    assert next(f for f in found if f.rule == "py-tls-verify-off").severity == "info"


def test_diff_keeps_only_touched_findings(project):
    root = project({"app.py": APP})
    assert rules(root, {"app.py": [(11, 11)]}) == [("flow-sql", "app.py:8", ""), ("py-http-no-timeout", "app.py:11", "")]
    assert rules(root, {"app.py": [(1, 2)]}) == []
    # Changing the source of a flow reports it even though the sink did not move.
    assert ("flow-sql", "app.py:8", "") in rules(root, {"app.py": [(7, 7)]})


def test_scripts_inside_pages_and_notebooks(project):
    page = '<template>\n<p v-html="x"/>\n</template>\n<script setup lang="ts">\nconst t = 1\neval(code)\n</script>\n'
    lang, code = embedded("vue", page)
    assert lang == "typescript" and code.split("\n")[5] == "eval(code)" and code.count("\n") == page.count("\n")
    cell = json.dumps({"cells": [
        {"cell_type": "markdown", "source": ["eval(input())\n"]},
        {"cell_type": "code", "source": ["%matplotlib inline\n", "import requests\n", 'requests.get("x", verify=False)']},
    ]}, indent=1)
    root = project({"c.vue": page, "n.ipynb": cell})
    line = cell.split("\n").index('    "requests.get(\\"x\\", verify=False)"') + 1
    found = rules(root)
    assert ("js-eval", "c.vue:6", "") in found and ("tpl-unescaped", "c.vue:2", "") in found
    assert ("py-tls-verify-off", f"n.ipynb:{line}", "") in found
    assert not any(r.startswith("flow") for r, _, _ in found)


def test_committed_env_file_is_reported_but_never_read(project):
    root = project({".env": "TOKEN=abc\n", "a.py": "x = 1\n"})
    for args in (["init", "-q"], ["add", "-A"]):
        subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
    found = run(build(root), Config(offline=True)).findings
    assert [(f.rule, f.file, f.code) for f in found] == [("secret-file-in-git", ".env", "")]


def test_chunks_and_processes_give_the_same_answer(project, monkeypatch):
    root = project({f"pkg/m{i}.py": APP for i in range(6)} | {f"web/m{i}.js": "eval(code)\n" for i in range(4)})
    whole = rules(root)
    monkeypatch.setattr(scan, "CHUNK_BYTES", 400)
    assert len(scan._chunks(list(build(root).files.values()))) > 3
    assert rules(root) == whole


def test_catalog_is_consistent():
    entries = catalog()
    lenses = {"injection", "access", "crypto-secrets", "files-network", "client", "logic", "reliability", "data",
              "infra", "pipeline", "ai", "memory"}
    assert len({e.id for e in entries}) == len(entries) > 150
    assert {e.lens for e in entries} <= lenses
