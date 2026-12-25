"""``spectra ci`` on build servers, with real repositories and simulated environments."""

import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml
from conftest import SHOP, write_tree

from spectra_audit.cli import build
from spectra_audit.cli.app import main
from spectra_audit.core.models import Finding

PING = "import os\n\nfrom flask import request\n\n\ndef ping():\n    os.system('ping ' + request.args['host'])\n"
VARIABLES = ("CI", "GITHUB_ACTIONS", "GITHUB_BASE_REF", "GITHUB_ACTOR", "GITHUB_EVENT_PATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY",
             "CI_MERGE_REQUEST_DIFF_BASE_SHA", "BITBUCKET_PR_DESTINATION_BRANCH", "SYSTEM_PULLREQUEST_TARGETBRANCH", "CHANGE_TARGET")


def git(folder: Path, *args: str) -> str:
    who = ["-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false",
           "-c", "init.defaultBranch=main"]
    return subprocess.run(["git", *who, *args], cwd=folder, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def checkout(tmp_path, monkeypatch) -> Path:
    """What a build server has for a pull request: no local main branch, HEAD on the change."""
    for name in VARIABLES:
        monkeypatch.delenv(name, raising=False)
    origin = write_tree(tmp_path / "origin", SHOP)
    git(origin, "init", "-q")
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "shop")
    git(origin, "checkout", "-qb", "feature")
    write_tree(origin, {"app/ping.py": PING, "README.md": "# Shop\n\nNow with ping.\n"})
    git(origin, "add", "-A")
    git(origin, "commit", "-qm", "ping")
    git(tmp_path, "clone", "-q", "origin", "work")
    work = tmp_path / "work"
    git(work, "checkout", "-q", "--detach")
    monkeypatch.chdir(work)
    return work


@pytest.fixture
def ci(capsys):
    def go(*args: str, code: int) -> tuple[str, str]:
        with pytest.raises(SystemExit) as end:
            main(["ci", "--offline", *args])
        out, err = capsys.readouterr()
        assert end.value.code == code, f"ended with {end.value.code}\n{out}\n{err}"
        return out, err
    return go


@pytest.fixture
def github(checkout, tmp_path, monkeypatch) -> Path:
    for name, value in {"CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_BASE_REF": "main", "GITHUB_ACTOR": "someone",
                        "GITHUB_OUTPUT": str(tmp_path / "output"), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}.items():
        monkeypatch.setenv(name, value)
    return checkout


def test_a_pull_request_is_judged_by_what_it_changes(github, ci, tmp_path):
    out, _ = ci("-o", str(tmp_path / "a.sarif"), code=1)
    (note,) = re.findall(r"^::error .*$", out, re.MULTILINE)
    assert note.startswith("::error file=app/ping.py,line=7,endLine=7,title=Spectra%3A ")
    assert "app/db.py" not in out and "\n::warning" not in out

    # What is printed in between is not read as commands.
    stop = re.match(r"::stop-commands::(\w{32})\n", out).group(1)
    assert out.index(f"\n::{stop}::\n") < out.index("::error ")

    summary = (tmp_path / "summary").read_text("utf-8")
    assert "The gate fails: 1 finding at high or above." in summary and "app/ping.py:7" in summary
    outputs = dict(line.split("=", 1) for line in (tmp_path / "output").read_text("utf-8").splitlines())
    assert outputs == {"findings": "1", "blocking": "1", "sarif": str(tmp_path / "a.sarif")}


def test_the_whole_project_and_a_softer_gate(github, ci, tmp_path):
    out, _ = ci("--full", "--fail-on", "never", code=0)
    assert "::error" not in out and "app/db.py:15" in out and out.count("\n::warning ") == 6
    assert "gate" not in (tmp_path / "summary").read_text("utf-8")


def test_a_report_on_standard_output_stays_readable(github, ci):
    out, err = ci("--format", "sarif", code=1)
    assert json.loads(out)["runs"][0]["results"]
    assert "::stop-commands::" in err and "::error " in err


def test_a_checkout_without_history_says_what_to_do(github, ci):
    git(github, "update-ref", "-d", "refs/remotes/origin/main")
    assert "fetch-depth: 0" in ci(code=2)[1]


@pytest.mark.parametrize(("name", "value"), [
    ("CI_MERGE_REQUEST_DIFF_BASE_SHA", ""), ("BITBUCKET_PR_DESTINATION_BRANCH", "main"),
    ("SYSTEM_PULLREQUEST_TARGETBRANCH", "refs/heads/main"), ("CHANGE_TARGET", "main"),
])
def test_other_build_servers(checkout, ci, monkeypatch, name, value):
    monkeypatch.setenv(name, value or git(checkout, "rev-parse", "origin/main"))
    out, _ = ci(code=1)
    assert "app/ping.py:7" in out and "app/db.py" not in out and "::" not in out


def test_a_folder_of_a_repository(github, ci, tmp_path):
    out, _ = ci("app", "-o", str(tmp_path / "a.sarif"), code=1)
    assert "::error file=app/ping.py,line=7," in out
    (result,) = json.loads((tmp_path / "a.sarif").read_text("utf-8"))["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/ping.py"


def test_a_change_that_edits_its_own_judge_is_pointed_out(github, ci):
    write_tree(github, {"spectra.toml": '[audit]\nexclude = ["app/**"]\n'})
    git(github, "add", "-A")
    git(github, "commit", "-qm", "quiet")
    assert "This change edits spectra.toml" in " ".join(ci(code=0)[0].split())
    assert "app/ping.py:7" in ci("--untrusted", code=1)[0]


@pytest.mark.parametrize(("event", "actor", "said"), [
    ({"base": "me/shop", "head": "other/shop"}, "someone", "comes from a fork"),
    ({"base": "me/shop", "head": None}, "someone", "comes from a fork"),
    ({"base": "me/shop", "head": "me/shop"}, "dependabot[bot]", "Dependabot started this build"),
])
def test_builds_without_secrets_fall_back_to_the_scan(github, ci, tmp_path, monkeypatch, event, actor, said):
    for name in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    repos = {side: {"repo": {"full_name": name} if name else None} for side, name in event.items()}
    write_tree(tmp_path, {"event.json": json.dumps({"pull_request": repos})})
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(tmp_path / "event.json"))
    monkeypatch.setenv("GITHUB_ACTOR", actor)
    out, _ = ci("--agent", "claude", code=1)
    assert said in " ".join(out.split()) and "static scan alone" in " ".join(out.split())


def test_a_key_that_is_there_is_used(tmp_path, monkeypatch):
    from spectra_audit.agents.catalog import Claude

    write_tree(tmp_path, {"event.json": json.dumps({"pull_request": {"base": {"repo": {"full_name": "a/b"}}, "head": {"repo": None}}})})
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(tmp_path / "event.json"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    assert build.without_secrets(Claude()) == ""


def test_annotations_cannot_carry_commands(monkeypatch):
    class Report:
        findings = [Finding(id="F1", title="a\n::set-output name=x::y", severity="high", lens="injection", file="a,b:c%.py", line=3,
                            impact="one%0A::error::two\nthree")]
        git = {"prefix": "sub dir/"}

        class gate:
            blocking = []
    (line,) = build.annotations(Report)
    assert "\n" not in line and line.startswith("::warning file=sub dir/a%2Cb%3Ac%25.py,line=3,endLine=3,title=Spectra%3A a %3A%3Aset-output")
    assert line.endswith("::one%250A::error::two three")


def test_the_action_starts_nothing_inside_the_checkout_but_the_audit():
    """Python imports from the folder it is started in, so a pull request could bring its own logging.py."""
    steps = yaml.safe_load((Path(__file__).parents[1] / "action.yml").read_text("utf-8"))["runs"]["steps"]
    inside = [s["name"] for s in steps if "run" in s and s.get("working-directory") != "${{ runner.temp }}"]
    assert inside == ["Audit"]
    script = next(s["run"] for s in steps if s.get("name") == "Audit")
    assert "python" not in script and '"$BIN/spectra" ci' in script
