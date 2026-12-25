"""Files, settings and surroundings that are broken, or made to break the audit."""

from __future__ import annotations

import base64
import os
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import pytest
import yaml
from conftest import write_tree

from spectra_audit.cli import doctor
from spectra_audit.cli.app import LEFT, main
from spectra_audit.core import paths
from spectra_audit.core.config import Config, ConfigError, load
from spectra_audit.core.inventory import build
from spectra_audit.engine import deps, flow, probe, scan
from spectra_audit.engine.syntax import Syntax

ROOT = Path(__file__).parents[1]
HOLE = "import os\nfrom flask import request\n\ndef ping():\n    os.system('ping ' + request.args['host'])\n"
KEY = "AKIA" + "Z7QXM4RTPLWN2VBC"


def found(root: Path) -> tuple[list[tuple[str, str]], list[str]]:
    result = scan.run(build(root), Config(offline=True))
    return [(f.file, f.rule) for f in result.findings], result.notes


# -- hostile files --------------------------------------------------------

@pytest.mark.parametrize(("name", "fill"), [("A.java", "a => "), ("b.py", "<!--"), ("d.cs", "<?php ")])
def test_a_text_the_parser_cannot_cope_with_costs_nothing_else(tmp_path, name, fill):
    write_tree(tmp_path, {name: f'key = "{KEY}"\n' + fill * 12_000, "app.py": HOLE})
    began = time.monotonic()
    hits, notes = found(tmp_path)
    assert time.monotonic() - began < 20
    assert ("app.py", "flow-command") in hits and any(file == name and rule.startswith("secret-") for file, rule in hits)
    assert notes == [f"{name} takes too long to parse; only pattern rules ran on it."]


def test_the_helper_goes_on_after_it_had_to_stop():
    assert probe.helper.parses("python", b"x = 1\n" * 1_000)
    assert not probe.helper.parses("java", b"a => " * 12_000)
    assert probe.helper.parses("java", b"class A { void f() { g(1); } }\n" * 1_000)


def test_without_the_helper_nothing_large_is_parsed(tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "START", "raise SystemExit(1)")
    monkeypatch.setattr(probe, "helper", probe._Helper())
    monkeypatch.setattr(scan, "Syntax", lambda path, *_: Syntax(path, *_) if path == "small.py" else pytest.fail(path))
    write_tree(tmp_path, {"small.py": HOLE, "large.py": f'key = "{KEY}"\n' + "x = 1\n" * 400, "other.py": "y = 2\n" * 400})
    hits, notes = found(tmp_path)
    assert ("small.py", "flow-command") in hits and any(rule.startswith("secret-") for _, rule in hits)
    assert notes == [scan.NO_HELPER]


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS does not keep to this limit")
def test_the_helper_cannot_use_more_memory_than_it_may():
    """Time alone does not protect: the parser can fill gigabytes within seconds."""
    began = time.monotonic()
    code = probe.START.replace("import main; main()", "import _limit_memory; _limit_memory(); a = bytearray(2 * 2**30)")
    done = subprocess.run([sys.executable, "-P", "-c", code], capture_output=True, text=True, timeout=60)
    assert done.returncode and "MemoryError" in done.stderr and time.monotonic() - began < 30


def test_code_is_parsed_in_a_fraction_of_the_time_it_may_take():
    code = b"class A {\n  void f(int a) { String s = \"x\" + a; g(s, 1, h(2)); }\n}\n" * 3_000
    probe.helper.parses("java", b"class A {}\n" * 200)  # starts the helper
    began = time.monotonic()
    assert probe.helper.parses("java", code)
    assert time.monotonic() - began < (1 + len(code) / probe.PACE) / 2


DEEP = 20_000


@pytest.mark.parametrize(("name", "text"), [
    (".github/workflows/ci.yml", "on: push\njobs: " + "[" * DEEP),
    (".github/workflows/ci.yml", "on: push\njobs: " + "{a: " * DEEP),
    ("package-lock.json", '{"packages": ' + '{"a":' * DEEP),
    ("package-lock.json", '{"packages": ' + "[" * DEEP + "]" * DEEP + "}"),
    ("uv.lock", "package = " + "[" * DEEP),
    ("pyproject.toml", "a = " + "[" * DEEP),
    ("notebook.ipynb", '{"cells": ' + "[" * DEEP),
    ("token.py", 'T = "eyJ' + base64.urlsafe_b64encode(b'{"a":' * DEEP).decode() + '.eyJhIjoxfQ.c2lnbmF0dXJlLXNpZ25hdHVyZQ"\n'),
    ("deep.py", "x = " + "(" * DEEP + ")" * DEEP + "\n"),
    ("deep.js", "f(" * DEEP + ")" * DEEP + "\n"),
])
def test_deep_nesting_does_not_stop_the_scan(tmp_path, name, text):
    write_tree(tmp_path, {name: text, "app.py": HOLE})
    assert ("app.py", "flow-command") in found(tmp_path)[0]


def test_links_are_followed_inside_the_project_only(tmp_path):
    root = write_tree(tmp_path / "p", {"src/app.py": HOLE, ".env": f"KEY={KEY}\n"})
    write_tree(tmp_path / "outside", {"secret.py": HOLE})
    try:
        (root / "again.py").symlink_to(root / "src/app.py")
        (root / "config.py").symlink_to(root / ".env")
        (root / "far.py").symlink_to(tmp_path / "outside/secret.py")
        (root / "folder").symlink_to(tmp_path / "outside", target_is_directory=True)
        (root / "loop.py").symlink_to(root / "loop.py")
    except OSError:
        pytest.skip("this account may not create links")
    inventory = build(root)
    assert sorted(path for path in inventory.files if path.endswith(".py")) == ["again.py", "src/app.py"]
    assert inventory.skipped["links to a protected file"] == 1 and inventory.skipped["links outside the project"] >= 1
    for name in ("config.py", "far.py", "folder/secret.py"):
        with pytest.raises(paths.PathError):
            paths.follow(root, name)


def test_an_odd_call_does_not_end_the_scan(tmp_path, monkeypatch):
    root = write_tree(tmp_path / "p", {
        "a.py": 'import subprocess\nsubprocess.run(args=["-c", "true"], env=["sh", "-c"])\nsubprocess.run(args=[], env=["sh", "-c"])\n',
        "b.py": HOLE})
    before = {f.file for f in scan.run(build(root), Config(offline=True)).findings}
    assert "b.py" in before
    follow = flow._Walker.run

    def odd(self):
        if self.fn.file == "a.py":
            raise ValueError
        return follow(self)

    monkeypatch.setattr(flow._Walker, "run", odd)
    result = scan.run(build(root), Config(offline=True))
    assert "b.py" in {f.file for f in result.findings}
    assert "The data flow in a.py could not be followed completely." in result.notes


def test_links_do_not_lead_into_git(tmp_path):
    root = write_tree(tmp_path / "p", {"app.py": HOLE, ".git/config": "[http]\n\textraheader = AUTHORIZATION: basic eDp5\n"})
    try:
        (root / "notes.txt").symlink_to(root / ".git/config")
        (root / "conf").symlink_to(root / ".git", target_is_directory=True)
    except OSError:
        pytest.skip("this account may not create links")
    for name in ("notes.txt", "conf/config"):
        with pytest.raises(paths.PathError):
            paths.follow(root, name)
    assert [f.path for f in build(root).files.values()] == ["app.py"]


# -- broken settings ------------------------------------------------------

@pytest.mark.parametrize(("text", "said"), [
    ("[audit]\nexclude = [1]\n", "audit.exclude must be a list of texts"),
    ("[audit]\nexclude = 'app'\n", "audit.exclude must be a list"),
    ("[audit\n", "is not valid TOML"),
    ("a = " + "[" * DEEP, "spectra.toml is"),
    (None, "cannot be read"),
])
def test_broken_settings_end_with_one_sentence(tmp_path, text, said):
    if text is None:
        (tmp_path / "spectra.toml").mkdir()
    else:
        write_tree(tmp_path, {"spectra.toml": text})
    with pytest.raises(ConfigError, match=said):
        load(tmp_path)


@pytest.mark.parametrize("text", ["{", "[]", '{"findings": 3}', "[" * DEEP])
def test_a_damaged_baseline_is_named(tmp_path, capsys, text):
    write_tree(tmp_path, {"app.py": HOLE, "spectra.baseline.json": text})
    with pytest.raises(SystemExit) as end:
        main(["scan", str(tmp_path), "--offline"])
    assert end.value.code == 2 and "is damaged" in " ".join(capsys.readouterr().err.split())


# -- surroundings ---------------------------------------------------------

def test_a_reader_that_leaves_is_no_fault(tmp_path):
    """As in `spectra rules | head -1`."""
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONUNBUFFERED": "1"}
    process = subprocess.Popen([sys.executable, "-m", "spectra_audit", "rules"], cwd=tmp_path, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.stdout.close()
    assert process.stderr.read() == b"" and process.wait(60) == LEFT


def test_doctor_does_not_wait_for_ever(monkeypatch):
    monkeypatch.setattr(doctor, "PATIENCE", 1)
    monkeypatch.setattr(doctor.link, "server", lambda: [sys.executable, "-c", "import time; time.sleep(60)"])
    began = time.monotonic()
    assert doctor.server() == ("bad", "MCP server", "does not answer. It said nothing.")
    assert time.monotonic() - began < 20


@pytest.mark.skipif(os.name == "nt", reason="bash on Windows may be the one of WSL, which sees other folders")
def test_more_options_of_the_action_may_span_lines(tmp_path):
    steps = yaml.safe_load((ROOT / "action.yml").read_text("utf-8"))["runs"]["steps"]
    script = next(s["run"] for s in steps if s.get("name") == "Audit")
    write_tree(tmp_path, {"spectra": '#!/bin/sh\nprintf "%s\\n" "$@"\n'})
    (tmp_path / "spectra").chmod(0o755)
    env = {**os.environ, "BIN": str(tmp_path), "FOLDER": ".", "FAIL_ON": "high", "AGENT": "", "AGENT_MODEL": "", "DEPTH": "",
           "FULL": "false", "MORE": "--only app/**\n  --exclude $(touch gone)\n", "RUNNER_TEMP": str(tmp_path)}
    done = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True)
    given = done.stdout.splitlines()
    assert done.returncode == 0, done.stderr
    assert given[given.index("--only") + 1] == "app/**" and given[given.index("--exclude") + 1:][:2] == ["$(touch", "gone)"]
    assert not (tmp_path / "gone").exists()


def test_the_commit_hook_runs_a_command_that_exists(tmp_path, monkeypatch, capsys):
    (hook,) = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text("utf-8"))
    program, *options = hook["entry"].split()
    assert program in tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["scripts"]
    for name in ("CI", "GITHUB_ACTIONS", "GITHUB_BASE_REF"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(write_tree(tmp_path, {"app.py": HOLE, "scratch.py": HOLE}))
    subprocess.run(["git", "init", "-q"], check=True)
    subprocess.run(["git", "-c", "core.autocrlf=false", "add", "app.py"], check=True)
    with pytest.raises(SystemExit) as end:
        main([*options, "--offline"])
    out = capsys.readouterr().out
    assert end.value.code == 1 and "app.py:5" in out and "scratch.py" not in out


# -- what counts as a dependency that ships -------------------------------

@pytest.mark.parametrize(("name", "dev"), [
    ("requirements.txt", False), ("requirements-docker.txt", False), ("requirements-latest.txt", False),
    ("requirements/production.txt", False), ("requirements-dev.txt", True), ("requirements/test.txt", True),
    ("dev-requirements.txt", True), ("requirements_docs.txt", True),
])
def test_development_requirements(name, dev):
    assert [p.dev for p in deps._requirements(name, "flask==1.0\n")] == [dev]


def test_only_required_go_modules_count():
    text = ("module a\n\nrequire (\n\tgolang.org/x/net v0.1.0\n)\n\nexclude (\n\tgolang.org/x/text v0.2.0\n)\n\n"
            "replace golang.org/x/net => golang.org/x/net v0.9.0\n\nrequire golang.org/x/sys v0.3.0\n")
    assert [p.name for p in deps._go_mod("go.mod", text)] == ["golang.org/x/net", "golang.org/x/sys"]


@pytest.mark.parametrize(("line", "hit"), [
    ("import requests\nrequests.get(url, verify=False)\n", True),
    ("import httpx\nclient.verify = False\n", True),
    ("import requests\nrequests.get(\n    url,\n    verify = False,\n)\n", True),
    ("from requests_oauthlib import OAuth2Session\nOAuth2Session(a).get(url, verify=False)\n", True),
    ("import requests\nverify = False\n", False),
    ("from sqlalchemy.ext.asyncio import AsyncSession\nusers.create(db, email, verify=False)\n", False),
    ("class ApiClient:\n    def save(self):\n        self.image.save_all(verify=False)\n", False),
    ("from authlib.integrations.httpx_client import AsyncOAuth2Client\nAsyncOAuth2Client(a, verify=False)\n", True),
    ("import requests\nform.save(verify=False)\n", False),
    ("import requests\ndef load(path, verify=False):\n    return path\n", False),
    ("store.open(path, verify=False)\n", False),
])
def test_only_connections_have_certificates(tmp_path, line, hit):
    write_tree(tmp_path, {"a.py": line})
    assert (("a.py", "py-tls-verify-off") in found(tmp_path)[0]) is hit
