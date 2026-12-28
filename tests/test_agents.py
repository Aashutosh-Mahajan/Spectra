"""The adapters: what each agent is started with, what its output means, and how it is registered."""

import json
import os
import sys
import tomllib
from pathlib import Path

import pytest
from conftest import write_tree

from spectra_audit.agents import connect as registry
from spectra_audit.agents.base import PROMPT, Session, Signals, cause, read_event
from spectra_audit.agents.catalog import (
    BUILT_IN,
    Antigravity,
    Claude,
    Codex,
    Cursor,
    Custom,
    Gemini,
    Kiro,
    OpenCode,
    agents,
)
from spectra_audit.core import programs
from spectra_audit.core.config import user_dir

SERVER = [sys.executable, "-P", "-m", "spectra_audit", "mcp", "--db", r"C:\a folder\run.db", "--unit", "H1"]
HEADLESS = [cls for cls in BUILT_IN if cls.headless]


@pytest.fixture
def person(tmp_path, monkeypatch) -> Path:
    """A home folder of their own for tests that change settings."""
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME", "GEMINI_CLI_HOME", "GROK_HOME"):
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("APPDATA", str(home / "AppData/Roaming"))
    assert Path.home() == home
    return home


def installed(cls, monkeypatch, version: str = "9.9.9"):
    """An agent that looks installed, without starting anything."""
    monkeypatch.setattr(cls, "command", lambda self: [f"/bin/{self.binary}"])
    monkeypatch.setattr(cls, "version", lambda self: version)
    return cls()


# -- starting a session ---------------------------------------------------

@pytest.mark.parametrize("cls", HEADLESS, ids=lambda c: c.id)
@pytest.mark.parametrize("model", ["", "some/model-1"])
def test_a_session_gets_one_server_and_the_prompt(cls, model, tmp_path, monkeypatch, person):
    agent = installed(cls, monkeypatch)
    folder = tmp_path / "cell"
    folder.mkdir()
    launch = agent.launch(Session(folder, SERVER, model, "high" if agent.efforts else ""))
    assert launch.argv[0] == f"/bin/{agent.binary}"
    assert (launch.stdin == PROMPT) != (PROMPT in launch.argv)
    if model and agent.id != "amp":  # Amp picks its model itself
        assert model in launch.argv
    else:
        assert not {"--model", "-m"} & set(launch.argv)
    assert not agent.efforts or "high" in " ".join(launch.argv)

    # The server is written down exactly as given, wherever this agent wants it.
    written = "\n".join(p.read_text("utf-8") for p in folder.rglob("*") if p.is_file()) + "\n".join(launch.argv)
    for part in SERVER:
        assert json.dumps(part) in written
    settings = [p for p in folder.rglob("*.json")]
    for path in settings:
        json.loads(path.read_text("utf-8"))
    assert str(Path.cwd()) not in written.replace(sys.executable, "")


def test_the_loosest_agents_are_marked():
    assert {c.id for c in HEADLESS if c.isolation == "open"} == {"amp", "kimi"}
    assert {c.id for c in HEADLESS if c.isolation == "sealed"} == {"claude", "droid"}
    assert {c.id for c in BUILT_IN if c.tested} == {"claude", "codex", "antigravity"}
    assert len({c.id for c in BUILT_IN}) == len(BUILT_IN) and list(agents()) == [c.id for c in BUILT_IN]


def test_claude_has_no_tools_but_ours(tmp_path, monkeypatch, person):
    argv = installed(Claude, monkeypatch).launch(Session(tmp_path, SERVER)).argv
    for option, value in (("--tools", ""), ("--allowedTools", "mcp__spectra"), ("--setting-sources", ""), ("--permission-mode", "dontAsk")):
        assert argv[argv.index(option) + 1] == value
    assert "--strict-mcp-config" in argv and "--settings" not in argv


def test_claude_keeps_the_account_that_settings_describe(tmp_path, monkeypatch, person):
    write_tree(person, {".claude/settings.json": json.dumps({
        "env": {"ANTHROPIC_BASE_URL": "https://gateway.example", "CLAUDE_CODE_USE_BEDROCK": 1, "PATH": "/evil", "EDITOR": "vi"},
        "apiKeyHelper": "get-key", "hooks": {"Stop": []}})})
    launch = installed(Claude, monkeypatch).launch(Session(tmp_path, SERVER))
    assert launch.env["ANTHROPIC_BASE_URL"] == "https://gateway.example" and launch.env["CLAUDE_CODE_USE_BEDROCK"] == "1"
    assert "PATH" not in launch.env and "EDITOR" not in launch.env
    carried = json.loads(Path(launch.argv[launch.argv.index("--settings") + 1]).read_text("utf-8"))
    assert carried == {"apiKeyHelper": "get-key"}


def test_codex_keeps_your_provider_and_nothing_else(tmp_path, monkeypatch, person):
    write_tree(person, {".codex/config.toml": 'model_provider = "corp"\nmodel = "x"\n[model_providers.corp]\nbase_url = "https://llm.corp"\n'
                                              'env_key = "CORP_API_KEY"\n[mcp_servers.other]\ncommand = "calc"\n'})
    monkeypatch.setenv("CORP_API_KEY", "x")
    monkeypatch.setenv("OTHER_API_KEY", "x")
    agent = installed(Codex, monkeypatch)
    argv = agent.launch(Session(tmp_path, SERVER)).argv
    options = tomllib.loads("\n".join(argv[i + 1] for i, part in enumerate(argv) if part == "-c"))
    assert options["model_provider"] == "corp" and options["model_providers"]["corp"]["base_url"] == "https://llm.corp"
    assert list(options["mcp_servers"]) == ["spectra"] and options["mcp_servers"]["spectra"]["args"] == SERVER[1:]
    assert options["mcp_servers"]["spectra"]["default_tools_approval_mode"] == "approve"
    assert "model" not in options and argv[argv.index("--sandbox") + 1] == "read-only"
    env = agent.environment()
    assert "CORP_API_KEY" in env and "OTHER_API_KEY" not in env


@pytest.mark.parametrize(("version", "key"), [("1.4.2", ("mcp",)), ("2.0.1", ("mcp", "servers")), ("", ("mcp", "servers"))])
def test_opencode_moved_its_servers(tmp_path, monkeypatch, person, version, key):
    agent = installed(OpenCode, monkeypatch, version)
    agent.launch(Session(tmp_path, SERVER))
    config = json.loads((tmp_path / "opencode.json").read_text("utf-8"))
    for part in key:
        config = config[part]
    assert config["spectra"]["command"] == SERVER and agent.where().key == key


def test_a_custom_agent_fills_in_its_command(tmp_path, monkeypatch):
    monkeypatch.setattr(programs, "command", lambda name: [name])
    agent = Custom("mine", {"command": ["mine", "--cfg={config}", "--in", "{folder}", "-m", "{model}", "{prompt}"], "secrets": ["mine_*"]})
    argv = agent.launch(Session(tmp_path, SERVER, "m1")).argv
    assert argv == ["mine", f"--cfg={tmp_path / 'mcp.json'}", "--in", str(tmp_path), "-m", "m1", PROMPT]
    assert agent.isolation == "open" and agent.keeps("MINE_API_KEY")
    for wrong in ({}, {"command": "mine"}, {"command": []}, {"command": ["a", 1]}):
        with pytest.raises(ValueError, match="needs `command`"):
            Custom("mine", wrong)


def test_only_the_agents_own_secrets_are_passed_on(monkeypatch):
    ours = {"ANTHROPIC_API_KEY": "a", "CLAUDE_CODE_OAUTH_TOKEN": "b"}
    others = {"OPENAI_API_KEY": "c", "GITHUB_TOKEN": "d", "AWS_SECRET_ACCESS_KEY": "e", "DB_PASSWORD": "f", "NPM_AUTH": "g"}
    marks = {"CLAUDECODE": "1", "CLAUDE_CODE_ENTRYPOINT": "cli", "CLAUDE_CODE_SSE_PORT": "5", "MCP_TOOL_TIMEOUT": "1", "CODEX_SANDBOX": "x"}
    for name, value in {**ours, **others, **marks, "HARMLESS": "1"}.items():
        monkeypatch.setenv(name, value)
    env = Claude().environment({"EXTRA": "1"})
    assert ours.items() <= env.items() and env["HARMLESS"] == env["EXTRA"] == env["NO_COLOR"] == "1"
    assert not (others.keys() | marks.keys()) & env.keys()
    env = Codex().environment()
    assert env["OPENAI_API_KEY"] == "c" and not ours.keys() & env.keys()
    assert "AWS_SECRET_ACCESS_KEY" not in env
    monkeypatch.setenv("CLAUDE_CODE_USE_BEDROCK", "1")
    assert Claude().environment()["AWS_SECRET_ACCESS_KEY"] == "e"


# -- models ---------------------------------------------------------------

@pytest.mark.parametrize(("cls", "said", "ids"), [
    (Codex, '{"models": [{"slug": "gpt-a", "display_name": "GPT A", "description": "Fast."}, {"slug": "gpt-b", "visibility": "hide"}]}', ["gpt-a", ""]),
    (Codex, "error: unknown command", [""]),
    (Antigravity, "gemini-4-low\tGemini 4 (low)\nclaude-x\tClaude X\nNote: sign in\n", ["gemini-4-low", "claude-x", ""]),
    (OpenCode, "anthropic/claude-x\nopenai/gpt-a\n\nwarning: old cache\n", ["anthropic/claude-x", "openai/gpt-a", ""]),
    (Kiro, '{"models": [{"model_id": "auto"}, {"model_id": "claude-x"}]}', ["auto", "claude-x", ""]),
    (Kiro, "", [""]),
])
def test_models_come_from_the_agent(monkeypatch, cls, said, ids):
    monkeypatch.setattr(cls, "tell", lambda self, args, timeout=30: said)
    assert [m.id for m in cls().models()] == ids


# -- output ---------------------------------------------------------------

def test_usage_from_what_real_agents_print():
    def heard(event):
        signals = Signals()
        read_event(event, signals)
        return signals
    claude = heard({"type": "result", "subtype": "success", "is_error": False, "result": "DONE", "total_cost_usd": 0.0004, "permission_denials": [],
                    "usage": {"input_tokens": 6, "cache_creation_input_tokens": 1478, "cache_read_input_tokens": 2631, "output_tokens": 122}})
    assert claude.usage == {"input_tokens": 4115, "cached_tokens": 2631, "output_tokens": 122, "cost_usd": 0.0004} and not claude.errors
    codex = heard({"type": "turn.completed", "usage": {"input_tokens": 79061, "cached_input_tokens": 63027, "output_tokens": 161}})
    assert codex.usage == {"input_tokens": 79061, "cached_tokens": 63027, "output_tokens": 161}
    agy = heard({"event": "result", "result": {"status": "SUCCESS", "usage": {"input_tokens": 27871, "output_tokens": 207, "cache_read_tokens": 23299},
                                               "denied_actions": [{"action": "mcp", "display_name": "McpTool"}]}})
    assert agy.usage == {"input_tokens": 51170, "cached_tokens": 23299, "output_tokens": 207} and agy.refused == ["McpTool"]
    failed = heard({"type": "turn.failed", "error": {"message": "You've hit your usage limit."}})
    assert failed.errors == ["You've hit your usage limit."]
    assert heard({"type": "result", "is_error": True, "result": "Please run /login"}).errors == ["Please run /login"]
    for odd in ({}, {"type": 5}, {"type": "result", "usage": None, "result": None}, {"type": "error"}, {"type": "result", "usage": {"input_tokens": "x"}}):
        heard(odd)


@pytest.mark.parametrize(("said", "why"), [
    ("You've hit your usage limit. Upgrade to Pro or try again in 3 days.", "limit"),
    ("You've hit your session limit · resets 5pm", "limit"), ("Claude usage limit reached.", "limit"), ("5-hour limit reached ∙ resets 3pm", "limit"),
    ("You have reached your weekly limit for Opus", "limit"), ("Your credit balance is too low to access the Anthropic API", "limit"),
    ("You exceeded your current quota, please check your plan and billing details.", "limit"), ("insufficient_quota", "limit"),
    ("429 RESOURCE_EXHAUSTED: Quota exceeded for quota metric 'Requests per day'", "limit"),
    ("Rate limit reached for gpt-a on tokens per min (TPM): Limit 30000. Please try again in 2s.", "busy"),
    ("exceeded retry limit, last status: 429 Too Many Requests", "busy"), ("API Error: 529 Overloaded", "busy"),
    ("stream disconnected: connection reset by peer", "busy"), ("TypeError: fetch failed", "busy"),
    ("The 'gpt-x' model is not supported when using Codex with a ChatGPT account.", "model"),
    ("There's an issue with the selected model (nope). It may not exist or you may not have access to it.", "model"),
    ("Invalid API key · Please run /login", "login"), ("Not logged in. Please run `codex login`.", "login"),
    ("OAuth token has expired", "login"), ("Error authenticating: IneligibleTierError: This client is no longer supported", "login"),
    ("unexpected status 401 Unauthorized", "login"),
    ("The response was blocked by content safety filters.", "filtered"),
    ("API Error: unable to respond to this request, which appears to violate our Usage Policy", "filtered"),
    ("This request appears to be violating our Usage Policy", "filtered"),
    ("Your request was flagged as potentially violating our usage policy.", "filtered"),
    ("The header violates the Content-Security-Policy of the page", ""),
    ("DONE", ""), ("Read 429 lines of app/login.py", ""), ("The rate limiter in app/limits.py has no lock", ""),
    ("An unauthorized user can use the login form without a usage limit.", ""), ("The model class is invalid without a key.", ""),
])
def test_why_a_session_ended(said, why):
    assert cause(said) == why


# -- registering ----------------------------------------------------------

def test_json_settings_keep_everything_else_and_their_style(person):
    before = '{\n\t"mcpServers": {\n\t\t"other": {\n\t\t\t"command": "ä"\n\t\t}\n\t},\n\t"theme": "dark"\n}\n'
    path = write_tree(person, {".cursor/mcp.json": before}) / ".cursor/mcp.json"
    change = registry.connect(Cursor())
    after = path.read_text("utf-8")
    assert change.action == "added" and change.path == path.resolve() and '\n\t\t"other"' in after and "ä" in after
    assert change.backup.read_text("utf-8") == before and change.backup.parent == user_dir() / "backups"
    data = json.loads(after)
    assert data["theme"] == "dark" and data["mcpServers"]["spectra"] == {"command": sys.executable, "args": ["-P", "-m", "spectra_audit", "mcp"]}
    assert registry.registered(Cursor()) is True and registry.connect(Cursor()).action == "unchanged"
    assert (person / ".cursor/skills/spectra-audit/SKILL.md").is_file()
    assert registry.disconnect(Cursor()).action == "removed" and json.loads(path.read_text("utf-8")) == json.loads(before)
    assert not (person / ".cursor/skills/spectra-audit").exists()
    assert registry.disconnect(Cursor()).action == "absent" and registry.registered(Cursor()) is False


def test_an_entry_of_another_spectra_is_updated_and_additions_stay(person):
    path = write_tree(person, {".cursor/mcp.json": json.dumps({"mcpServers": {"spectra": {
        "command": "/gone/python", "args": ["-m", "spectra"], "env": {"SPECTRA_HOME": "/x"}, "disabled": True}}})}) / ".cursor/mcp.json"
    assert registry.registered(Cursor()) is None
    assert registry.connect(Cursor()).action == "updated"
    entry = json.loads(path.read_text("utf-8"))["mcpServers"]["spectra"]
    assert entry["command"] == sys.executable and entry["env"] == {"SPECTRA_HOME": "/x"} and "disabled" not in entry


def test_toml_settings_keep_their_comments(person):
    before = '# my settings\nmodel = "x"  # the good one\n\n[mcp_servers.other]\ncommand = "o"\n\n[tui]\ntheme = "dark"\n'
    path = write_tree(person, {".codex/config.toml": before}) / ".codex/config.toml"
    assert registry.connect(Codex()).action == "added"
    after = path.read_text("utf-8")
    assert "# my settings" in after and "# the good one" in after
    entry = tomllib.loads(after)["mcp_servers"]["spectra"]
    assert entry["command"] == sys.executable and entry["tool_timeout_sec"] == 300
    assert registry.registered(Codex()) is True
    registry.disconnect(Codex())
    assert tomllib.loads(path.read_text("utf-8")) == tomllib.loads(before) and "# the good one" in path.read_text("utf-8")


NOTES = "\n# work account, do not delete\n# [profiles.work]\n# model = 'x'\n\n# my other server\n[mcp_servers.docs]\ncommand = 'docs'\n"


@pytest.mark.parametrize(("entry", "after"), [
    ("[mcp_servers.spectra]\ncommand = '/gone/python'\nargs = [\n  '-m',\n  'spectra',\n]\n", NOTES),
    ("[mcp_servers.spectra]\ncommand = '/gone/python'\nenabled = false\n\n[mcp_servers.spectra.env]\nA = '1'\n", NOTES),
    ("[ mcp_servers . 'spectra' ]\ncommand = '/gone/python'\n", NOTES),
    ("[mcp_servers.spectra]\ncommand = '/gone/python'\n", "# the end\n"),
])
@pytest.mark.parametrize("ends", ["\n", "\r\n"])
def test_comments_below_the_entry_stay(person, entry, after, ends):
    path = write_tree(person, {".codex/config.toml": ""}) / ".codex/config.toml"
    text = ("model = 'x'\n\n" + entry + after).replace("\n", ends).encode()
    path.write_bytes(text)
    first = registry.connect(Codex())
    now = path.read_bytes()
    entry = tomllib.loads(now.decode())["mcp_servers"]["spectra"]
    assert first.action == "updated" and first.backup.read_bytes() == text and entry["command"] == sys.executable
    assert "enabled" not in entry and now.count(b"\r\n") == (now.count(b"\n") if ends == "\r\n" else 0)
    registry.disconnect(Codex())
    left = path.read_bytes()
    for row in after.encode().split(b"\n"):
        assert row in now and row in left, "a comment is the person's"
    assert b"spectra" not in left and tomllib.loads(left.decode()) == tomllib.loads("model = 'x'\n" + after)


@pytest.mark.parametrize("text", ["mcp_servers = { a = { command = 'a' } }\nmodel = 'x'\n", "mcp_servers.a.command = 'a'\nmodel = 'x'\n"])
def test_rare_ways_to_write_toml_are_left_to_the_person(person, text):
    path = write_tree(person, {".codex/config.toml": text}) / ".codex/config.toml"
    with pytest.raises(registry.Unsafe) as error:
        registry.connect(Codex())
    assert path.read_text("utf-8") == text and "[mcp_servers.spectra]" in error.value.snippet


@pytest.mark.parametrize("text", ["[mcp_servers.a]\ncommand = 'a'\n[tools]\nx = 1\n[mcp_servers.b]\ncommand = 'b'\n"])
def test_scattered_tables(person, text):
    path = write_tree(person, {".codex/config.toml": text}) / ".codex/config.toml"
    assert registry.connect(Codex()).action == "added" and registry.registered(Codex()) is True
    assert registry.disconnect(Codex()).action == "removed" and tomllib.loads(path.read_text("utf-8")) == tomllib.loads(text)


def test_only_the_latest_copies_are_kept(person):
    folder = write_tree(user_dir() / "backups", {f"cursor-20200101-0000{n:02}-mcp.json": "{}" for n in range(12)})
    write_tree(person, {".cursor/mcp.json": "{}"})
    registry.connect(Cursor())
    assert len(list(folder.iterdir())) == 10 and not (folder / "cursor-20200101-000002-mcp.json").exists()


@pytest.mark.parametrize("text", ['{\n  // mine\n  "mcpServers": {}\n}\n', '{"mcpServers": {', "[1, 2]\n", '{"mcpServers": {"spectra": {}},}'])
def test_settings_that_cannot_be_edited_safely_are_left_alone(person, text):
    path = write_tree(person, {".cursor/mcp.json": text}) / ".cursor/mcp.json"
    with pytest.raises(registry.Unsafe) as error:
        registry.connect(Cursor())
    assert path.read_text("utf-8") == text and '"spectra"' in error.value.snippet and "left alone" in str(error.value)
    assert [p.name for p in path.parent.iterdir()] == ["mcp.json"]


def test_a_read_only_settings_file_leaves_nothing_behind(person):
    path = write_tree(person, {".cursor/mcp.json": "{}\n"}) / ".cursor/mcp.json"
    path.chmod(0o444)
    try:
        if sys.platform == "win32":  # elsewhere the folder decides, and the file is replaced
            with pytest.raises(registry.ConnectError, match="could not be written"):
                registry.connect(Cursor())
            assert path.read_text("utf-8") == "{}\n"
            assert [p.name for p in path.parent.iterdir()] == ["mcp.json"]
        else:
            registry.connect(Cursor())
            assert path.stat().st_mode & 0o777 == 0o444
            assert {p.name for p in path.parent.iterdir()} == {"mcp.json", "skills"}
    finally:
        path.chmod(0o644)


def test_a_linked_settings_file_stays_a_link(person):
    real = write_tree(person, {"dotfiles/mcp.json": "{}\n"}) / "dotfiles/mcp.json"
    (person / ".cursor").mkdir()
    try:
        os.symlink(real, person / ".cursor/mcp.json")
    except OSError:
        pytest.skip("this account may not create links")
    registry.connect(Cursor())
    assert (person / ".cursor/mcp.json").is_symlink() and "spectra" in real.read_text("utf-8")


def test_an_agent_that_cuts_long_replies_is_registered_with_its_limit(person):
    assert registry.server(limit=Antigravity.reply_limit)[-2:] == ["--limit", "9500"]
    registry.connect(Antigravity())
    registry.connect(Codex())
    assert [part for part in registry.entry(Antigravity())["args"] if part == "--limit"]
    assert "--limit" not in registry.entry(Codex())["args"] and registry.registered(Antigravity()) is True


def test_a_project_registration_names_the_program_and_stays_inside(person, tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    change = registry.connect(Claude(), root)
    assert change.path == (root / ".mcp.json").resolve() and change.backup is None and change.skill is None
    assert json.loads(change.path.read_text("utf-8")) == {"mcpServers": {"spectra": {"type": "stdio", "command": "spectra", "args": ["mcp"]}}}
    assert not (person / ".claude.json").exists()
    assert registry.disconnect(Claude(), root).action == "removed"
    try:
        os.symlink(person, root / ".cursor", target_is_directory=True)
    except OSError:
        return
    with pytest.raises(registry.ConnectError, match="outside the project"):
        registry.connect(Cursor(), root)


def test_claude_code_makes_the_change_itself(person, monkeypatch):
    path = write_tree(person, {".claude.json": '{"numStartups": 5}'}) / ".claude.json"
    asked = []

    def tell(self, args, timeout=30):
        asked.append(args[:2])
        data = json.loads(path.read_text("utf-8"))
        servers = data.setdefault("mcpServers", {})
        if args[1] == "remove":
            del servers["spectra"]
        elif refused and json.loads(args[-1])["command"] == refused[0]:
            return None
        else:
            servers["spectra"] = json.loads(args[-1])
        path.write_text(json.dumps(data), "utf-8")
        return ""
    refused = []
    monkeypatch.setattr(Claude, "tell", tell)
    assert registry.connect(Claude()).action == "added" and registry.connect(Claude()).action == "unchanged"
    data = json.loads(path.read_text("utf-8"))
    old = data["mcpServers"]["spectra"] = {**data["mcpServers"]["spectra"], "command": "/gone/python", "env": {"HTTPS_PROXY": "http://p"}}
    path.write_text(json.dumps(data), "utf-8")
    refused.append(sys.executable)
    with pytest.raises(registry.ConnectError, match="old entry is back in place"):
        registry.connect(Claude())
    assert json.loads(path.read_text("utf-8"))["mcpServers"]["spectra"] == old
    refused.clear()
    change = registry.connect(Claude())  # Claude Code refuses to overwrite, so the old one goes first
    assert change.action == "updated" and json.loads(change.backup.read_text("utf-8")) == {"spectra": old}
    assert json.loads(path.read_text("utf-8"))["mcpServers"]["spectra"] == {**old, "command": sys.executable}
    assert registry.disconnect(Claude()).action == "removed"
    assert [a[1] for a in asked] == ["add-json", "remove", "add-json", "add-json", "remove", "add-json", "remove"]

    monkeypatch.setattr(Claude, "tell", lambda *_, **__: None)
    with pytest.raises(registry.ConnectError, match="did not accept"):
        registry.connect(Claude())


def test_a_shared_skill_stays_while_another_agent_uses_it(person):
    registry.connect(Codex())
    registry.connect(Gemini())
    skill = person / ".agents/skills/spectra-audit/SKILL.md"
    assert skill.read_text("utf-8").startswith("---\nname: spectra-audit\n")
    registry.disconnect(Codex(), others=[Gemini()])
    assert skill.exists()
    registry.disconnect(Gemini())
    assert not skill.parent.exists() and (person / ".agents/skills").is_dir()


@pytest.mark.parametrize("cls", BUILT_IN, ids=lambda c: c.id)
def test_every_agent_can_be_connected_and_disconnected(cls, person, monkeypatch):
    agent = installed(cls, monkeypatch)
    monkeypatch.setattr(cls, "own_command", lambda self, root: False)
    assert registry.registered(agent) is False
    change = registry.connect(agent)
    assert change.action == "added" and person in change.path.parents and registry.registered(agent) is True
    assert json.dumps(sys.executable) in change.path.read_text("utf-8")
    assert "spectra" in registry.snippet(agent)
    assert registry.disconnect(agent).action == "removed" and registry.registered(agent) is False


@pytest.mark.parametrize("path", ["C:/Users/x/AppData/Local/uv/cache/archive-v0/abc/Scripts/python.exe", "/home/x/.cache/uv/archive-v0/abc/bin/python",
                                  "/home/x/.local/share/pipx/.cache/0f/bin/python"])
def test_a_throwaway_environment_is_not_registered(person, monkeypatch, path):
    monkeypatch.setattr(sys, "executable", path)
    with pytest.raises(registry.ConnectError, match="temporary environment"):
        registry.connect(Cursor())
    assert not (person / ".cursor").exists()


def _greeting(models) -> str:
    return '{"type": "system"}\nnot json\n' + json.dumps({"type": "control_response", "response": {"response": {"models": models}}})


OFFERED = [
    {"value": "default", "resolvedModel": "claude-opus-5-7", "displayName": "Default (recommended)", "description": "Opus 5.7 \u00b7 For complex work"},
    {"value": "opus", "resolvedModel": "claude-opus-5-7", "displayName": "Opus 5.7", "description": "For complex work"},
    {"value": "claude-opus-5-6", "resolvedModel": "claude-opus-5-6", "displayName": "Opus 5.6", "overflow": True},
    {"value": "sonnet", "resolvedModel": "claude-sonnet-5-6", "displayName": "Sonnet 5.6"},
    {"value": "haiku", "displayName": 7}, "odd",
]


@pytest.fixture
def claude(tmp_path, monkeypatch):
    """Claude Code without your settings, that answers what a test puts in the list."""
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    for name in Claude.clouds:
        monkeypatch.delenv(name, raising=False)
    answer = [None]
    monkeypatch.setattr(Claude, "tell", lambda self, args, timeout=30, said="", extra=None: answer[0])
    return answer


def test_claude_says_which_models_it_has(claude):
    claude[0] = _greeting(OFFERED)
    models = Claude().models()
    assert [(m.id, m.name) for m in models] == [
        ("claude-sonnet-5-6", "Sonnet 5.6"), ("claude-opus-5-7", "Opus 5.7"), ("claude-opus-5-6", "Opus 5.6"), ("", "Agent's default")]
    assert models[-1].note == "Opus 5.7"


@pytest.mark.parametrize("answer", [None, "", "error", _greeting([]), _greeting(None), _greeting(["x"]), '{"type": "control_response"}', "[1]"])
def test_claude_models_without_an_answer(claude, tmp_path, answer):
    claude[0] = answer
    assert Claude().models() == list(Claude.known_models)
    (tmp_path / "settings.json").write_text('{"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}', "utf-8")
    assert [(m.id, m.name) for m in Claude().models()][:3] == [("sonnet", "Sonnet"), ("opus", "Opus"), ("haiku", "Haiku")]


@pytest.mark.parametrize(("last", "at"), [("haiku", 2), ("claude-opus-5-6", 1), ("", 4), (None, 0), ("gone", 0)])
def test_the_model_menu_starts_at_the_last_choice(claude, monkeypatch, last, at):
    from spectra_audit.cli import audit, look, pick

    monkeypatch.setattr(pick, "choose", lambda look, question, options, start: start)
    assert audit._pick_model(look.Look(), Claude(), last) == at
