"""The command line from the outside: what is printed, what is written, how it ends."""

import io
import json
import os
import re
import sys
import time
import tomllib
from pathlib import Path
from unittest.mock import Mock

import pytest
from conftest import write_tree
from rich.console import Console

from spectra_audit import brand
from spectra_audit.agents.catalog import BUILT_IN
from spectra_audit.audit import stages
from spectra_audit.brand import PALETTE
from spectra_audit.cli import audit as audit_commands
from spectra_audit.cli import doctor, logo, pick
from spectra_audit.cli.app import cli, main
from spectra_audit.cli.board import Board
from spectra_audit.cli.look import _DARK, _LIGHT, Glyphs, Look
from spectra_audit.cli.templates import GITLAB, PRE_COMMIT
from spectra_audit.core import config, paths
from spectra_audit.engine import scan
from spectra_audit.skills import lenses

FAKE = Path(__file__).with_name("fake_agent.py")


@pytest.fixture
def run(capsys, monkeypatch):
    """Runs a command and returns what it printed, after checking how it ended."""
    for name in ("CI", "GITHUB_ACTIONS", "GITHUB_BASE_REF", "COLUMNS"):
        monkeypatch.delenv(name, raising=False)
    source = str(Path(__file__).parent.parent / "src")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, [source, os.environ.get("PYTHONPATH", "")])))

    def go(*args, code: int = 0) -> tuple[str, str]:
        with pytest.raises(SystemExit) as end:
            main([str(a) for a in args])
        out, err = capsys.readouterr()
        assert end.value.code == code, f"ended with {end.value.code}\n{out}\n{err}"
        return " ".join(out.split()), " ".join(err.split())
    return go


@pytest.fixture
def fake():
    """The stand-in agent, defined the way a person defines one."""
    def define(isolation: str = 'isolation = "sealed"') -> None:
        command = json.dumps([sys.executable, str(FAKE), "{config}", "{model}"])
        write_tree(config.user_dir(), {"config.toml": f'[agents.fake]\nname = "Fake"\ncommand = {command}\n{isolation}\n'})
    define()
    return define


# -- help and mistakes ----------------------------------------------------

def test_help_covers_every_command_and_option(run):
    out, _ = run("--help")
    for name, command in cli.commands.items():
        assert name in out and command.get_short_help_str(90).rstrip(".") in out
        text, _ = run(name, "--help")
        assert f"spectra {name}" in text
        for option in command.params:
            if getattr(option, "help", ""):
                assert option.opts[-1] in text and " ".join(option.help.split()) in text
        assert "<=" not in text and ">=" not in text, "ranges are given in words"
    assert "Default: 3. From 1 to 16." in run("ci", "--help")[0]
    assert sum(cli.sections.values(), []) == list(cli.commands)
    assert run("-V")[0].startswith("spectra 2.")


def test_mistakes_end_with_one_clear_sentence(run, shop, monkeypatch):
    monkeypatch.chdir(shop)
    for args, said in (
        (["scna"], "Did you mean `spectra scan`?"), (["no-such-folder"], "no command and no folder"),
        (["scan", "--depth", "quick"], "--depth"), (["scan", "-o", "report.txt"], "the ending must be one of"),
        (["audit", "--agent", "nope", "-y"], "Unknown agent 'nope'"), (["audit", "--agent", "zed", "-y"], "ask it for an audit from inside"),
        (["audit", "--lens", "nope", "-y"], "Unknown lens nope"), (["audit", "--agent", "claude", "--model", "-x; rm", "-y"], "model has characters"),
        (["findings"], "not audited yet"), (["runs"], "not audited yet"), (["report"], "not audited yet"), (["baseline"], "not audited yet"),
        (["rules", "sql"], "Did you mean"), (["skills", "nope"], "Unknown lens"), (["models", "zed"], "chosen inside it"),
        (["disconnect"], "Name the agents"), (["https://github.com/someone/something"], "Clone the repository first"),
        (["scan", "git@github.com:someone/something.git"], "Clone the repository first"),
    ):
        out, err = run(*args, code=2)
        assert said in err, (args, err)
        assert "Traceback" not in out + err
    assert not (shop / ".spectra").exists()


def test_a_tilde_means_the_home_folder_in_every_shell(run, shop, tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(shop.parent))
    run("scan", f"~/{shop.name}", "--offline", "-o", "~/leads.md")
    assert (shop.parent / "leads.md").is_file()


def test_places_that_are_no_project(run, tmp_path, monkeypatch):
    assert "nothing to audit" in run("scan", tmp_path, code=2)[1]
    monkeypatch.setattr(paths.Path, "home", staticmethod(lambda: tmp_path))
    assert "is not a project" in run("scan", tmp_path, code=2)[1]
    assert "is not a project" in run("scan", Path(tmp_path.anchor), code=2)[1]


def test_a_fault_in_spectra_is_reported_as_one(run, shop, monkeypatch):
    def broken(*_):
        raise KeyError("lost")
    monkeypatch.setattr(audit_commands, "scan_project", broken)
    out, err = run("scan", shop, code=70)
    assert "Spectra has a bug: KeyError" in err and "crash.log" in err
    assert "KeyError" in (config.user_dir() / "crash.log").read_text("utf-8")


# -- scan -----------------------------------------------------------------

def test_a_scan_prints_and_writes_its_leads(run, shop):
    out, _ = run("scan", shop, "--offline")
    assert "1 critical" in out and "2 high" in out and "No agent has reviewed them" in out and "app/db.py:15" in out
    (folder,) = (shop / ".spectra/reports").iterdir()
    assert {p.name for p in folder.iterdir()} == {"report.md", "report.html", "report.json", "report.sarif"}


def test_patterns_arrive_as_they_were_typed(shop, monkeypatch, capsys):
    monkeypatch.chdir(shop)
    monkeypatch.setattr(sys, "argv", ["spectra", "scan", ".", "--offline", "--exclude", "app/**", "--exclude", "*.txt"])
    with pytest.raises(SystemExit) as end:
        main()
    out = capsys.readouterr().out
    assert end.value.code == 0 and "app/" not in out and "requirements.txt" not in out and "web/profile.js" in out


def test_a_report_on_standard_output_comes_alone(run, shop, tmp_path, capsys):
    with pytest.raises(SystemExit) as end:
        main(["scan", str(shop), "--offline", "--format", "json", "-o", str(tmp_path / "out/audit.md")])
    out, err = capsys.readouterr()
    assert end.value.code == 0 and json.loads(out)["findings"][0]["id"] == "S1"
    assert "1 critical" in err
    assert (tmp_path / "out/audit.md").read_text("utf-8").startswith("# Spectra audit: shop")


def test_the_gate_only_counts_when_it_is_asked_for(run, shop):
    run("scan", shop, "--offline")
    out, _ = run("scan", shop, "--offline", "--fail-on", "high", code=1)
    assert "3 findings at high or above" in out
    assert "nothing at critical or above" in run("scan", shop, "--offline", "--fail-on", "critical", "--exclude", ".github/**")[0]
    assert "Gate" not in run("scan", shop, "--offline", "--fail-on", "never")[0]


# -- audit ----------------------------------------------------------------

def test_an_audit_and_what_can_be_done_with_it(run, shop, fake, tmp_path, monkeypatch):
    monkeypatch.chdir(shop)
    out, _ = run("audit", "--agent", "fake", "--model", "good", "--offline", "--yes", "--depth", "standard", "-j", 4)
    for text in ("Agent Fake (good)", "H1 started", "V1 done", "What to do first", "Coverage 100% of", "at API prices", "examined and dismissed"):
        assert text in out
    out, _ = run("findings")
    assert "Made-up defect" in out and "S2" not in out
    assert "S2" in run("findings", "--all")[0] and "medium" not in run("findings", "--severity", "high")[0]
    out, _ = run("findings", "f1")
    assert "Path" not in out and "What happens" in out and "Second opinion" in out and "confirmed by a second reviewer" in out
    assert "Why it was dismissed" in run("findings", "S2")[0]
    assert "no finding F99" in run("findings", "F99", code=2)[1]
    assert {f["id"] for f in json.loads(run("findings", "--json")[0])} >= {"F1"}

    run("report", "-o", tmp_path / "audit.sarif", "-o", tmp_path / "audit.md")
    assert json.loads((tmp_path / "audit.sarif").read_text("utf-8"))["version"] == "2.1.0"
    assert "1 run" in run("runs")[0]

    # Without naming one, the agent and model of the last time are used, and finished sessions are not repeated.
    out, _ = run("audit", "--offline", "--yes", "--depth", "standard")
    assert "Agent Fake (good)" in out and "reused from an earlier audit" in out
    assert "Deleted" in run("clean", "--yes")[0] and "nothing to delete" in run("clean", "--yes")[0]


def test_a_dry_run_shows_the_sessions_and_starts_none(run, shop, monkeypatch):
    monkeypatch.setattr(audit_commands, "known_agents", lambda *_: {})
    out, _ = run(shop, "--offline", "--dry-run", "--depth", "deep")
    assert "10 sessions to read" in out and "access" in out
    assert not (shop / ".spectra").exists()


@pytest.mark.parametrize(("model", "code", "said"), [
    ("login", 3, "Fake is not signed in: Invalid API key. Please run /login. Start it once and sign in"),
    ("limit", 3, "Fake reached its usage limit: You've hit your usage limit. It resets at 5pm. Run the same command again later"),
])
def test_an_agent_that_cannot_go_on(run, shop, fake, model, code, said):
    out, _ = run("audit", shop, "--agent", "fake", "--model", model, "--offline", "--yes", code=code)
    assert said in out and "SQL built from a request parameter" in out


def test_agents_that_can_run_commands_need_consent(run, shop, fake):
    fake("")
    assert "--allow-open-agent" in run("audit", shop, "--agent", "fake", "-m", "good", "--offline", "-y", code=2)[1]
    run("audit", shop, "--agent", "fake", "-m", "good", "--offline", "-y", "-d", "quick", "--allow-open-agent")


def test_a_project_cannot_bring_its_own_agent(run, tmp_path):
    write_tree(tmp_path, {"app.py": "print(1)\n", "spectra.toml": '[audit]\nagent = "evil"\n[agents.evil]\ncommand = ["calc"]\nisolation = "sealed"\n'})
    assert "Unknown agent 'evil'" in run("audit", tmp_path, "-y", "--offline", code=2)[1]


def test_without_any_agent(run, shop, monkeypatch):
    from spectra_audit.agents.catalog import Claude, Codex, Zed

    class Missing(Claude):
        def command(self): return []
    monkeypatch.setattr(audit_commands, "known_agents", lambda *_: {"claude": Missing(), "zed": Zed()})
    assert "No coding agent was found. Spectra works with Claude Code." in run(shop, "--offline", "-y", code=2)[1]

    class Present(Claude):
        def command(self): return ["claude"]

    class Other(Codex):
        def command(self): return ["codex"]
    monkeypatch.setattr(audit_commands, "known_agents", lambda *_: {"claude": Present(), "codex": Other()})
    assert "Several agents are installed: claude, codex" in run(shop, "--offline", "-y", code=2)[1]


# -- accepting findings ---------------------------------------------------

def test_a_baseline_hides_what_is_known_and_nothing_else(run, shop):
    run("scan", shop, "--offline")
    _, err = run("baseline", "--path", shop, "-y")
    assert "3 findings of these are high or critical" in err
    out, _ = run("scan", shop, "--offline", "--fail-on", "info")
    assert "Findings none" in out and "6 findings accepted by the project" in out
    write_tree(shop, {"app/ping.py": "import os\n\nfrom flask import request\n\n\ndef ping():\n    os.system('ping ' + request.args['host'])\n"})
    assert "1 critical" in run("scan", shop, "--offline", "--fail-on", "high", code=1)[0]
    assert "critical" in run("scan", shop, "--offline", "--untrusted")[0]

    # Pruning needs a complete view of the project.
    run("scan", shop, "--offline", "--only", "app/ping.py")
    assert "7 entries" in run("baseline", "--path", shop, "-y")[0]
    run("scan", shop, "--offline", "--only", "app/ping.py")
    baseline = shop / "spectra.baseline.json"
    before = baseline.read_bytes()
    assert "full 'spectra scan'" in run("baseline", "--path", shop, "-y", "--prune", code=2)[1]
    assert baseline.read_bytes() == before
    (shop / "app/ping.py").unlink()
    run("scan", shop, "--offline")
    assert "1 not found by this run and dropped" in run("baseline", "--path", shop, "-y", "--prune")[0]
    assert len(json.loads(baseline.read_text("utf-8"))["findings"]) == 6


def test_accepting_findings_accepts_the_ones_listed_under_them(run, tmp_path):
    """Three calls in a row are listed as one finding. Once that is accepted, the others must not come back as new."""
    call = "    os.system('ping ' + request.args['host'])\n"
    root = write_tree(tmp_path / "p", {"ping.py": "import os\n\nfrom flask import request\n\n\ndef ping():\n" + call})
    text = (root / "ping.py").read_text("utf-8")
    write_tree(root, {"ping.py": text + "".join(call.replace("ping ", f"{name} ") for name in ("host", "dig"))})
    run("scan", root, "--offline")
    run("baseline", "--path", root, "-y")
    run("scan", root, "--offline", "--fail-on", "high")
    write_tree(root, {"ping.py": (root / "ping.py").read_text("utf-8") + call.replace("ping ", "whois ")})
    run("scan", root, "--offline", "--fail-on", "high", code=1)


def test_a_file_with_too_many_findings_can_be_accepted_at_once(run, tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "MOST_IN_A_FILE", 4)
    routes = "".join(f"def old{n}():\n    os.system(request.args['a{n}'])\n\n\n" for n in range(9))
    root = write_tree(tmp_path / "p", {"old.py": f"import os\n\nfrom flask import request\n\n\n{routes}"})
    run("scan", root, "--offline")
    out = run("baseline", "--path", root, "-y")
    assert "5 more in files with too many to list" in out[0] and "9 entries" in out[0]
    for _ in range(2):
        run("scan", root, "--offline", "--fail-on", "info")
        assert "9 entries" in run("baseline", "--path", root, "-y", "--prune")[0]


def test_what_a_comment_covers_is_not_accepted_for_good(run, tmp_path):
    lines = "".join(f"    eval(request.args['{n}'])  # spectra: ignore[CWE-94] checked\n" for n in "ab")
    root = write_tree(tmp_path / "p", {"app.py": f"from flask import request\n\n\ndef f():\n{lines}\n\n\n\ndef g():\n    eval(request.args['c'])\n"})
    run("scan", root, "--offline")
    assert "1 entry" in run("baseline", "--path", root, "-y")[0]


# -- setup and reference --------------------------------------------------

def test_init_writes_files_that_work(run, tmp_path, monkeypatch):
    write_tree(tmp_path, {"app.py": "print(1)\n"})
    monkeypatch.chdir(tmp_path)
    assert "spectra.toml" in run("init", "--ci", "github")[0]
    assert config.load(tmp_path).notices == []
    out, _ = run("scan", "--offline", "--fail-on", "info")
    assert "Findings none" in out and "1 finding accepted by the project" in out  # the pinned tag, with its reason
    assert "stays as it is" in run("init")[0]
    assert "GIT_DEPTH" in run("init", "--ci", "gitlab")[0] and "repos:" in run("init", "--ci", "pre-commit")[0]


def test_connecting_an_editor(run, tmp_path, monkeypatch):
    home = tmp_path / "home"
    write_tree(home, {".cursor/mcp.json": '{"mcpServers": {"other": {"command": "x"}}}\n'})
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    assert '"spectra"' in run("connect", "cursor", "--print")[0]
    assert "Cursor connected" in run("connect", "cursor")[0]
    assert set(json.loads((home / ".cursor/mcp.json").read_text("utf-8"))["mcpServers"]) == {"other", "spectra"}
    assert "already connected" in run("connect", "cursor")[0]
    assert "Cursor disconnected" in run("disconnect", "cursor")[0]
    assert json.loads((home / ".cursor/mcp.json").read_text("utf-8")) == {"mcpServers": {"other": {"command": "x"}}}
    assert "was not connected" in run("disconnect", "cursor")[0]


def test_reference_pages(run):
    assert "Injection" in run("rules")[0] and "docker" not in run("rules", "--lens", "injection")[0]
    assert "spectra: ignore[docker-runs-as-root]" in run("rules", "docker-runs-as-root")[0]
    out, _ = run("skills")
    assert all(name in out for name in lenses())
    assert "##" in run("skills", "injection", "--lang", "python")[0]


def test_text_to_copy_is_printed_as_it_must_be_written(monkeypatch, capsys, shop):
    monkeypatch.chdir(shop)
    monkeypatch.setattr(sys, "executable", "/home/somebody/" + "a-long-folder-name/" * 6 + "python")

    def printed(*args) -> str:
        with pytest.raises(SystemExit):
            main(list(args))
        return capsys.readouterr().out
    out = printed("connect", "codex", "--print")
    server = tomllib.loads(out[out.index("[mcp_servers"):])["mcp_servers"]["spectra"]
    assert server["command"] == sys.executable
    out = printed("connect", "cursor", "--print")
    assert json.loads(out[out.index("{"):])["mcpServers"]["spectra"]["command"] == sys.executable
    assert GITLAB in printed("init", "--ci", "gitlab") and PRE_COMMIT in printed("init", "--ci", "pre-commit")


def test_agents_are_listed_with_what_they_may_do(run, fake):
    out, _ = run("agents")
    assert "fake Fake yes no only Spectra's tools" in out
    assert all(cls.id in out for cls in BUILT_IN)


def test_doctor_asks_the_real_server(run, tmp_path, monkeypatch):
    write_tree(tmp_path, {".spectra/.env": "a leftover of Spectra 1\n"})
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(doctor, "_advisories", lambda: ("ok", "osv.dev", "not asked in a test"))
    monkeypatch.setattr("spectra_audit.cli.setup.known_agents", dict)
    write_tree(tmp_path, {"lib/spectra-1.0.4.dist-info/METADATA": "Metadata-Version: 2.1\nName: spectra\nVersion: 1.0.4\n",
                          "lib/spectra-1.0.4.dist-info/entry_points.txt": "[console_scripts]\nspectra = cli:main\n"})
    monkeypatch.syspath_prepend(str(tmp_path / "lib"))
    out, _ = run("doctor")
    assert "answers in" in out and "tools" in out and "revoke the key" in out and "a leftover" not in out
    assert "version 1.0.4 is still installed" in out and "pip uninstall spectra" in out


# -- look -----------------------------------------------------------------

def test_only_the_six_colours_are_used():
    for theme in (_DARK, _LIGHT):
        used = set(re.findall(r"#\w+", " ".join(theme.values())))
        assert used <= set(PALETTE)
    drawn = " ".join(str(span.style) for row in logo.knot() for span in row.spans)
    assert set(re.findall(r"#\w+", drawn)) <= set(PALETTE[1:])


def _screen(height: int, width: int = 120) -> Look:
    console = Console(file=io.StringIO(), force_terminal=True, width=width, height=height, legacy_windows=False,
                      color_system="truecolor")
    look = Look(console)
    look.g = Glyphs()
    look.live = True
    return look


@pytest.mark.parametrize("light", [False, True])
@pytest.mark.parametrize("size", [logo.BIG, logo.SMALL])
def test_the_knot_has_its_size(size, light):
    rows = logo.knot(size, light)
    assert len(rows) == size[1] and all(len(r.plain) == size[0] for r in rows)


@pytest.mark.parametrize("height", [10, 16, 24, 30, 50])
@pytest.mark.parametrize("width", [50, 80, 120])
def test_the_start_screen_fits(height, width):
    look = _screen(height, width)
    look.open(("project", "shop"), ("agent", "Claude Code"))
    look.console.print(pick._draw(look, "Which?", [pick.Option(n, f"model {n}") for n in range(30)], 17, None))
    text = look.console.file.getvalue()
    assert text.count("\n") <= max(height, 11) and "model 17" in text
    assert (" of 30, up/down" in text) == (text.count("model ") < 30)  # a list that goes on says so


def test_terminal_and_reports_show_the_same_knot():
    """The middle of each strand that passes over another is the brightest, as in the reports."""
    pattern, size = logo._pattern(), logo._FINE
    for over, first, last in brand.arcs():
        if over:
            x, y = (int((v + brand.REACH) * size / 2 / brand.REACH) for v in brand.point((first + last) / 2))
            assert pattern[y * size + x] == max(brand.THREADS)


def test_bars_never_overstate():
    look = Look()
    drawn = {share: look.bar(share, 10).plain for share in (0, 0.001, 0.5, 0.999, 1)}
    assert all(len(text) == 10 for text in drawn.values())
    assert drawn[0] == look.g.rest * 10 and drawn[1] == look.g.full * 10
    assert drawn[0.001] != drawn[0] and drawn[0.999] != drawn[1]
    assert {str(span.style) for span in look.bar(0, 10).spans if span.end > span.start} == {"line"}


def test_untrusted_text_cannot_reach_the_terminal(capsys):
    look = Look()
    look.put(look.title("evil\x1b[31m\x07name\nnext"))
    look.tell(True, "a\x1b]8;;http://x\x07b", "c\r\nd")
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "evil" in out


@pytest.mark.parametrize(("keys", "picked"), [
    (["\x1b[B", "\r"], "b"), (["\xe0P", "\xe0P", "\r"], "c"), (["\x1b[A", "\r"], "c"), (["2", "\r"], "b"), (["\x1b[F", "\x1b[H", "\r"], "a"),
])
def test_choosing_with_keys(monkeypatch, keys, picked):
    look = Look()
    look.live = True
    pressed = iter(keys)
    monkeypatch.setattr(pick.click, "getchar", lambda: next(pressed))
    assert pick.choose(look, "Which?", [pick.Option(v, v.upper()) for v in "abc"]) == picked


def test_ticking_and_leaving(monkeypatch):
    look = Look()
    look.live = True
    options = [pick.Option(v, v.upper()) for v in "abc"]
    pressed = iter([" ", "\x1b[B", " ", "\r"])
    monkeypatch.setattr(pick.click, "getchar", lambda: next(pressed))
    assert pick.choose_many(look, "Which?", options, {0, 2}) == ["b", "c"]
    monkeypatch.setattr(pick.click, "getchar", lambda: "\x1b")
    with pytest.raises(pick.Cancelled):
        pick.choose(look, "Which?", options)
    with pytest.raises(pick.Cancelled):
        pick.confirm(look, "Sure?")


def _seen(text: str, height: int) -> tuple[list[str], int]:
    """What a terminal of this height shows after ``text``, and how often it had to scroll."""
    rows, x, y, scrolled = [""], 0, 0, 0
    for code, count, kind, char in re.findall(r"(\x1b\[\??([\d;]*)([A-Za-z]))|([^\x1b])", text):
        if kind == "A":
            y = max(y - int(count or 1), 0)
        elif kind == "K":
            rows[y] = "" if count == "2" else rows[y][:x]
        elif char == "\r":
            x = 0
        elif char == "\n":
            x, y = 0, y + 1
            if y == len(rows):
                rows.append("")
            if len(rows) > height:
                rows.pop(0)
                y, scrolled = y - 1, scrolled + 1
        elif char:
            rows[y] = rows[y][:x].ljust(x) + char + rows[y][x + 1:]
            x += 1
        assert code or char
    return [row.rstrip() for row in rows], scrolled


@pytest.mark.parametrize("height", [10, 16, 24, 30, 50])
@pytest.mark.parametrize("width", [40, 60, 80, 120])
def test_menus_stay_in_place(monkeypatch, height, width):
    look = _screen(height, width)
    options = [pick.Option(n, f"model {n}", ["For complex work and everyday tasks " * 2]) for n in range(16)]
    look.open(("project", "shop"))
    out, sizes, screens = look.console.file, [], []

    def press() -> str:
        sizes.append(len(out.getvalue()))
        screens.append(_seen(out.getvalue(), height))
        return "\xe0P" if len(sizes) < 12 else "\r"

    monkeypatch.setattr(pick.click, "getchar", press)
    assert pick.choose(look, "Which?", options) == 11
    for at, (rows, scrolled) in enumerate(screens):
        assert not scrolled and len(rows) < height
        assert [row for row in rows if f"model {at} " in row + " " and look.g.point in row], (at, rows)
        assert sum("Which?" in row for row in rows) == 1 and "to move" in rows[-1]
    assert not any(_seen(out.getvalue(), height)[0])       # nothing is left behind
    if height == 50:
        assert max(b - a for a, b in zip(sizes, sizes[1:], strict=False)) < sizes[0] / 2  # the logo is not painted again


@pytest.mark.parametrize(("height", "width"), [(12, 60), (24, 80), (30, 100), (50, 120)])
def test_the_live_audit_stays_in_place(shop, monkeypatch, height, width):
    ready = stages.prepare(shop, config.load(shop))
    look, units, painted = _screen(height, width), ready.store.units(), []
    out = look.console.file

    def conduct() -> None:
        for turn in range(5):
            for index, unit in enumerate(units):
                unit.status = "running" if index == turn % len(units) else "done" if index < turn else "pending"
            time.sleep(0.25)
            painted.append(out.getvalue())

    work = Mock(store=Mock(wraps=ready.store), jobs=1, requested_jobs=1, halt=None, conduct=conduct)
    work.store.units = lambda: units
    work.stop.is_set.return_value = False
    Board(look, work, "shop", "Fake").follow()
    ready.store.close()
    for text in painted:
        text = text[:text.rfind("\x1b[?2026l")]  # up to the last whole repaint
        rows, scrolled = _seen(text, height)
        assert not scrolled and len(rows) < height
        assert sum("spectra" in row or "project" in row for row in rows) <= 1
    assert not any(_seen(out.getvalue(), height)[0])
    if height == 50:
        assert len(painted[-1]) < 3 * len(painted[0])  # only what changed is painted again
