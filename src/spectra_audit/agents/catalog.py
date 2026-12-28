"""The agents Spectra knows.

``tested`` marks the ones audits were run with while building Spectra. The
others follow their vendors' documentation. Each session starts in an empty
folder, so the audited project's own agent settings never take effect.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib
from dataclasses import replace
from pathlib import Path
from typing import Any

from spectra_audit.agents.base import (
    PROMPT,
    SYSTEM,
    Agent,
    Launch,
    Model,
    Place,
    Session,
    flat,
    home,
    read_json,
    shared_skills,
    stdio,
    toml_value,
    write_json,
)
from spectra_audit.core import programs

DEFAULT = Model("", "Agent's default")


def _app_data(*parts: str) -> Path:
    """The per-user settings folder of desktop programs on this system."""
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA") or Path.home() / "AppData/Roaming", *parts)
    if sys.platform == "darwin":
        return Path(Path.home(), "Library", "Application Support", *parts)
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config", *parts)


class Claude(Agent):
    id, name, binary = "claude", "Claude Code", "claude"
    site = "https://code.claude.com/docs"
    tested = True
    reply_limit = 28_000
    efforts = ("low", "medium", "high", "xhigh", "max")
    known_models = (
        Model("claude-sonnet-5-6", "Sonnet 5.6", "good balance of depth and cost"),
        Model("claude-opus-5-6", "Opus 5.6", "most thorough"), Model("claude-haiku-5-5", "Haiku 5.5", "fastest and cheapest"),
        Model("claude-fable-5-2", "Fable 5.2"), DEFAULT,
    )
    clouds = tuple(f"CLAUDE_CODE_USE_{name}" for name in ("BEDROCK", "VERTEX", "FOUNDRY", "MANTLE"))
    secrets = ("ANTHROPIC_*", "CLAUDE_CODE_OAUTH_TOKEN")
    ci = "CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`) or ANTHROPIC_API_KEY"
    # Claude Code rewrites this file all the time, so it is only read here; changes go through `claude mcp`.
    place = Place(home(".claude.json", env="CLAUDE_CONFIG_DIR"), ".mcp.json", extra={"type": "stdio"},
                  skills=home("skills", env="CLAUDE_CONFIG_DIR", default=".claude"))

    def keeps(self, name: str) -> bool:
        cloud = any(os.environ.get(name) for name in self.clouds)
        return super().keeps(name) or (cloud and name.startswith(("AWS_", "GOOGLE_", "AZURE_")))

    def models(self) -> list[Model]:
        """What Claude Code offers this account, the current versions first. If it does not say, those known here."""
        env = self.sign_in()[0]
        question = {"type": "control_request", "request_id": "models", "request": {"subtype": "initialize"}}
        # Only the greeting that programs exchange with it at the start. There is no prompt, so no model is used.
        answer = self.tell(["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose", "--tools", "",
                            "--strict-mcp-config", "--setting-sources", "", "--disable-slash-commands",
                            "--no-session-persistence"], 20, json.dumps(question) + "\n", env)
        if found := self.offered(answer or ""):
            return found
        if any({**os.environ, **env}.get(name) for name in self.clouds):  # they have ids of their own, but know the short names
            return [replace(m, id=m.id.split("-")[1], name=m.name.split()[0]) if m.id else m for m in self.known_models]
        return list(self.known_models)

    @staticmethod
    def offered(answer: str) -> list[Model]:
        """The models in the reply to the greeting."""
        listed: Any = None
        for line in answer.splitlines():
            try:
                event = json.loads(line)
                if event["type"] == "control_response":
                    listed = event["response"]["response"]["models"]
            except (ValueError, KeyError, TypeError):
                continue
        current, older, default = {}, {}, DEFAULT
        for item in listed if isinstance(listed, list) else []:
            if not isinstance(item, dict):
                continue
            ref, name = item.get("resolvedModel") or item.get("value"), item.get("displayName")
            note = item.get("description") or ""
            if not all(isinstance(text, str) for text in (ref, name, note)) or not ref:
                continue
            if item.get("value") == "default":
                default = replace(DEFAULT, note=note.split(" \u00b7 ")[0])
            else:
                (older if item.get("overflow") else current).setdefault(ref, Model(ref, name, note))
        found = sorted(current.values(), key=lambda m: "sonnet" not in m.id)  # the balanced one is where the menu starts
        found += [m for ref, m in older.items() if ref not in current]
        return [*found, default] if found else []

    def own_command(self, root: Path | None) -> bool:
        return root is None

    def registration(self, entry: dict[str, Any]) -> list[str]:
        return ["mcp", "add-json", "--scope", "user", "spectra", json.dumps(entry)]

    def removal(self) -> list[str]:
        return ["mcp", "remove", "--scope", "user", "spectra"]

    @staticmethod
    def sign_in() -> tuple[dict[str, str], dict[str, str]]:
        """How your own settings sign in: variables, and commands that fetch credentials.

        A session ignores your settings, so that hooks and plugins stay out of it. Accounts that are
        set up there, such as a gateway or a cloud provider, have to be carried over.
        """
        settings = read_json(Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "settings.json")
        env = settings.get("env") if isinstance(settings.get("env"), dict) else {}
        wanted = re.compile(r"^(?:ANTHROPIC_|CLAUDE_CODE_USE_|CLAUDE_CODE_SKIP_\w+_AUTH$|AWS_|GOOGLE_|AZURE_|CLOUD_ML_REGION$"
                            r"|VERTEX_|HTTPS?_PROXY$|NO_PROXY$|NODE_EXTRA_CA_CERTS$)")
        commands = {k: settings[k] for k in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport") if settings.get(k)}
        return {k: str(v) for k, v in env.items() if wanted.match(k)}, commands

    def launch(self, session: Session) -> Launch:
        config = write_json(session.folder / "mcp.json", {"mcpServers": {"spectra": stdio(session.server)}})
        env, commands = self.sign_in()
        argv = [
            *self.command(), "-p", "--mcp-config", str(config), "--strict-mcp-config", "--tools", "", "--allowedTools",
            "mcp__spectra", "--setting-sources", "", "--disable-slash-commands", "--system-prompt", SYSTEM,
            "--output-format", "stream-json", "--verbose", "--no-session-persistence", "--permission-mode", "dontAsk",
        ]
        if session.model:
            argv += ["--model", session.model]
        if session.effort:
            argv += ["--effort", session.effort]
        if commands:
            argv += ["--settings", str(write_json(session.folder / "settings.json", commands))]
        return Launch(argv, PROMPT, {**env, "MCP_TIMEOUT": "60000", "MCP_TOOL_TIMEOUT": "300000"})


class Codex(Agent):
    id, name, binary = "codex", "Codex", "codex"
    site = "https://learn.chatgpt.com/docs/codex/cli"
    isolation = "fenced"
    tested = True
    reply_limit = 28_000
    efforts = ("low", "medium", "high", "xhigh")
    secrets = ("OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN")
    ci = "CODEX_API_KEY"
    place = Place(home("config.toml", env="CODEX_HOME", default=".codex"), ".codex/config.toml", ("mcp_servers",),
                  {"startup_timeout_sec": 60, "tool_timeout_sec": 300}, shared_skills)
    hint = "Codex reads a project's .codex/config.toml only in folders you trust."

    def models(self) -> list[Model]:
        try:
            listed = json.loads(self.ask("debug", "models"))["models"]
        except (ValueError, KeyError, TypeError):
            return [DEFAULT]
        found = [Model(m["slug"], m.get("display_name") or m["slug"], (m.get("description") or "").strip().rstrip("."))
                 for m in listed if isinstance(m, dict) and m.get("slug") and m.get("visibility", "list") == "list"]
        return [*found, DEFAULT]

    def provider(self) -> dict[str, Any]:
        """Your own model provider. A session ignores your other settings, so this has to be carried over."""
        path = self.place.path() if self.place.path else Path()
        try:
            settings = tomllib.loads(path.read_text("utf-8-sig"))
        except (OSError, ValueError):
            return {}
        name = settings.get("model_provider")
        details = settings.get("model_providers", {}).get(name)
        if not isinstance(name, str) or not isinstance(details, dict):
            return {}
        return {"model_provider": name, **flat(details, f"model_providers.{name}.")}

    def keeps(self, name: str) -> bool:
        return super().keeps(name) or name in {v for k, v in self.provider().items() if k.endswith(".env_key")}

    def launch(self, session: Session) -> Launch:
        server = "mcp_servers.spectra."
        options = {
            **self.provider(),
            server + "command": session.server[0], server + "args": session.server[1:],
            server + "default_tools_approval_mode": "approve", server + "startup_timeout_sec": 60,
            server + "tool_timeout_sec": 300, server + "required": True, "web_search": "disabled",
        }
        if session.effort:
            options["model_reasoning_effort"] = session.effort
        argv = [
            *self.command(), "exec", "--json", "--ephemeral", "--ignore-user-config", "--ignore-rules",
            "--skip-git-repo-check", "-C", str(session.folder), "--sandbox", "read-only", "--disable", "shell_tool",
        ]
        if session.model:
            argv += ["-m", session.model]
        for key, value in options.items():
            argv += ["-c", f"{key}={toml_value(value)}"]
        return Launch([*argv, "-"], PROMPT)


class Antigravity(Agent):
    id, name, binary = "antigravity", "Antigravity", "agy"
    site = "https://antigravity.google/docs/cli"
    isolation = "fenced"
    tested = True
    reply_limit = 9_500     # it writes anything above 10 KiB to a file, which a session may not open
    efforts = ("low", "medium", "high", "xhigh", "max")
    secrets = ("GEMINI_API_KEY", "GOOGLE_API_KEY", "ANTIGRAVITY_*")
    ci = "GEMINI_API_KEY"
    place = Place(home(".gemini", "config", "mcp_config.json"), ".agents/mcp_config.json", extra={"timeoutSeconds": 300},
                  skills=shared_skills)

    def models(self) -> list[Model]:
        rows = [line.split("\t") for line in self.ask("models", timeout=45).splitlines() if "\t" in line]
        return [*(Model(r[0].strip(), r[1].strip()) for r in rows if re.fullmatch(r"[\w./:-]+", r[0].strip())), DEFAULT]

    def launch(self, session: Session) -> Launch:
        entry = stdio(session.server, timeoutSeconds=300)
        write_json(session.folder / ".agents/mcp_config.json", {"mcpServers": {"spectra": entry}})
        settings = write_json(session.folder / "settings.json", {"permissions": {
            "allow": ["mcp(spectra/*)"],
            "deny": ["command(*)", "write_file(*)", "read_file(*)", "read_url(*)", "execute_url(*)"],
        }})
        argv = [*self.command()]
        if session.model:
            argv += ["--model", session.model]
        if session.effort:
            argv += ["--effort", session.effort]
        return Launch([
            *argv, "--output-format", "stream-json", "--mode", "auto", "--disable-slash-commands", "--settings", str(settings),
            "--print-timeout", f"{session.seconds}s", "-p", PROMPT,
        ])


class Copilot(Agent):
    id, name, binary = "copilot", "GitHub Copilot", "copilot"
    site = "https://docs.github.com/copilot/concepts/agents/about-copilot-cli"
    isolation = "fenced"
    efforts = ("low", "medium", "high", "xhigh")
    known_models = (Model("auto", "Auto", "Copilot picks"), DEFAULT)
    secrets = ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")
    ci = "COPILOT_GITHUB_TOKEN"
    place = Place(home(".copilot", "mcp-config.json"), ".mcp.json", extra={"type": "local", "tools": ["*"]},
                  skills=home(".copilot", "skills"))
    hint = "Copilot in VS Code reads the same file."

    def launch(self, session: Session) -> Launch:
        config = write_json(session.folder / "mcp.json", {"mcpServers": {"spectra": {
            "type": "local", **stdio(session.server), "tools": ["*"]}}})
        argv = [
            *self.command(), "-p", PROMPT, "--output-format", "json", f"--additional-mcp-config=@{config}",
            "--disable-builtin-mcps", "--allow-tool=spectra", "--deny-tool=shell,write,url,read,memory", "--no-ask-user",
            "--no-custom-instructions", "--no-auto-update",
        ]
        if session.model:
            argv += ["--model", session.model]
        if session.effort:
            argv += ["--effort", session.effort]
        return Launch(argv)


class Gemini(Agent):
    id, name, binary = "gemini", "Gemini CLI", "gemini"
    site = "https://geminicli.com/docs"
    isolation = "fenced"
    secrets = ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS")
    ci = "GEMINI_API_KEY"
    known_models = (DEFAULT,)
    place = Place(home("settings.json", env="GEMINI_CLI_HOME", default=".gemini"), ".gemini/settings.json",
                  extra={"timeout": 300_000}, skills=shared_skills)
    hint = "Google moved personal accounts to Antigravity. Gemini CLI still works with an API key or a company account."
    note = "not for personal accounts"
    built_in = ("run_shell_command", "write_file", "replace", "read_file", "read_many_files", "glob", "grep_search",
                "search_file_content", "list_directory", "web_fetch", "google_web_search", "save_memory")
    folder = ".gemini"

    def launch(self, session: Session) -> Launch:
        write_json(session.folder / self.folder / "settings.json", {
            "mcpServers": {"spectra": stdio(session.server, trust=True, timeout=300_000)},
            "mcp": {"allowed": ["spectra"]}, "tools": {"exclude": list(self.built_in)},
        })
        return Launch(self.arguments(session))

    def arguments(self, session: Session) -> list[str]:
        argv = [*self.command(), "--skip-trust", "--output-format", "stream-json", "--approval-mode", "default"]
        if session.model:
            argv += ["-m", session.model]
        return [*argv, "-p", PROMPT]


class Qwen(Gemini):
    id, name, binary = "qwen", "Qwen Code", "qwen"
    site = "https://qwenlm.github.io/qwen-code-docs"
    secrets = ("OPENAI_API_KEY", "DASHSCOPE_API_KEY", "BAILIAN_*", "QWEN_*")
    ci = "OPENAI_API_KEY with OPENAI_BASE_URL and OPENAI_MODEL"
    place = Place(home(".qwen", "settings.json"), ".qwen/settings.json", extra={"timeout": 300_000},
                  skills=home(".qwen", "skills"))
    hint = ""
    note = ""
    folder = ".qwen"

    def arguments(self, session: Session) -> list[str]:
        argv = [*self.command(), "--output-format", "stream-json", "--system-prompt", SYSTEM, "--exclude-tools",
                "shell,write,edit", "--max-wall-time", f"{session.seconds}s"]
        if session.model:
            argv += ["--model", session.model]
        return [*argv, "-p", PROMPT]


class OpenCode(Agent):
    id, name, binary = "opencode", "OpenCode", "opencode"
    site = "https://opencode.ai/docs"
    isolation = "fenced"
    secrets = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_*", "OPENROUTER_API_KEY", "OPENCODE_*",
               "GROQ_API_KEY", "XAI_API_KEY", "DEEPSEEK_API_KEY", "MISTRAL_API_KEY")
    ci = "the key of your model provider, for example ANTHROPIC_API_KEY"
    place = Place(home("opencode", "opencode.json", env="XDG_CONFIG_HOME", default=".config"), "opencode.json",
                  ("mcp", "servers"), {"type": "local"}, shared_skills, as_list=True)

    def second(self) -> bool:
        """Whether this is version 2, which moved the servers one level down."""
        version = self.version()
        return not version or int(version.split(".")[0]) >= 2

    def where(self) -> Place:
        return self.place if self.second() else replace(self.place, key=("mcp",))

    def models(self) -> list[Model]:
        rows = [line.strip() for line in self.ask("models").splitlines()]
        return [*(Model(r) for r in rows if re.fullmatch(r"[\w.-]+/[\w./:@-]+", r)), DEFAULT]

    def launch(self, session: Session) -> Launch:
        entry: dict[str, Any] = {"type": "local", "command": session.server}
        if self.second():
            rules = [{"action": a, "resource": "*", "effect": "deny"} for a in
                     ("shell", "edit", "read", "glob", "grep", "list", "webfetch", "websearch", "task")]
            config = {"mcp": {"servers": {"spectra": {**entry, "timeout": {"startup": 60_000, "execution": 300_000}}}},
                      "permissions": [*rules, {"action": "spectra_*", "resource": "*", "effect": "allow"}]}
        else:
            config = {"mcp": {"spectra": {**entry, "enabled": True, "timeout": 60_000}},
                      "permission": {"bash": "deny", "edit": "deny", "webfetch": "deny", "spectra_*": "allow"}}
        write_json(session.folder / "opencode.json", config)
        argv = [*self.command(), "run", *(["--standalone"] if self.second() else []), "--format", "json"]
        if session.model:
            argv += ["--model", session.model]
        return Launch([*argv, PROMPT])


class Kiro(Agent):
    id, name, binary = "kiro", "Kiro", "kiro-cli"
    site = "https://kiro.dev/docs/cli"
    isolation = "fenced"
    secrets = ("KIRO_API_KEY",)
    ci = "KIRO_API_KEY"
    place = Place(home(".kiro", "settings", "mcp.json"), ".kiro/settings/mcp.json")
    hint = "The Kiro editor and the Kiro CLI share this file."

    def installed(self) -> bool:
        return super().installed() or (Path.home() / ".kiro").is_dir()

    def models(self) -> list[Model]:
        try:
            data = json.loads(self.ask("chat", "--list-models", "--format", "json"))
        except ValueError:
            return [DEFAULT]
        rows = data.get("models", []) if isinstance(data, dict) else data
        ids = [str(r.get("model_id") or r.get("id") or r.get("name") or "") if isinstance(r, dict) else str(r) for r in rows]
        return [*(Model(i) for i in ids if i), DEFAULT]

    def launch(self, session: Session) -> Launch:
        write_json(session.folder / ".kiro/settings/mcp.json", {"mcpServers": {"spectra": stdio(session.server)}})
        argv = [*self.command(), "chat", "--no-interactive", "--require-mcp-startup", "--trust-tools=@spectra",
                "--trust-workspace"]
        if session.model:
            argv += ["--model", session.model]
        return Launch([*argv, PROMPT])


class Droid(Agent):
    id, name, binary = "droid", "Factory Droid", "droid"
    site = "https://docs.factory.com"
    secrets = ("FACTORY_API_KEY",)
    ci = "FACTORY_API_KEY"
    known_models = (DEFAULT,)
    place = Place(home(".factory", "mcp.json"), ".factory/mcp.json", extra={"type": "stdio"},
                  skills=home(".factory", "skills"))

    def launch(self, session: Session) -> Launch:
        write_json(session.folder / ".factory/mcp.json", {"mcpServers": {"spectra": {
            "type": "stdio", **stdio(session.server), "disabled": False}}})
        argv = [*self.command(), "exec", "-o", "stream-json", "--only-tools", "MCP:spectra", "--append-system-prompt", SYSTEM,
                "--cwd", str(session.folder)]
        if session.model:
            argv += ["-m", session.model]
        return Launch([*argv, PROMPT])


class Grok(Agent):
    id, name, binary = "grok", "Grok Build", "grok"
    site = "https://docs.grok.com/build"
    isolation = "fenced"
    secrets = ("XAI_API_KEY", "GROK_*")
    ci = "XAI_API_KEY"
    known_models = (DEFAULT,)
    place = Place(home(".grok", "config.toml"), ".grok/config.toml", ("mcp_servers",), {"startup_timeout_sec": 60},
                  shared_skills)

    def launch(self, session: Session) -> Launch:
        folder = session.folder / ".grok"
        folder.mkdir()
        (folder / "config.toml").write_text(
            f"[mcp_servers.spectra]\ncommand = {toml_value(session.server[0])}\nargs = {toml_value(session.server[1:])}\n"
            "startup_timeout_sec = 60\n", "utf-8")
        argv = [*self.command(), "--no-auto-update", "--cwd", str(session.folder), "--output-format", "streaming-json",
                "--permission-mode", "dontAsk", "--allow", "MCPTool(spectra__*)"]
        for tool in ("Bash", "Edit", "Read", "Grep", "WebFetch", "WebSearch"):
            argv += ["--deny", tool]
        if session.model:
            argv += ["-m", session.model]
        return Launch([*argv, "-p", PROMPT])


class Amp(Agent):
    id, name, binary = "amp", "Amp", "amp"
    site = "https://ampcode.com/docs"
    isolation = "open"
    secrets = ("AMP_API_KEY",)
    ci = "AMP_API_KEY"
    known_models = (DEFAULT,)
    place = Place(home("amp", "settings.json", env="XDG_CONFIG_HOME", default=".config"), ".amp/settings.json",
                  ("amp.mcpServers",), skills=home("agents", "skills", env="XDG_CONFIG_HOME", default=".config"))

    def launch(self, session: Session) -> Launch:
        config = json.dumps({"spectra": stdio(session.server)})
        return Launch([*self.command(), "--mcp-config", config, "--stream-json", "-x", PROMPT])


class Kimi(Agent):
    id, name, binary = "kimi", "Kimi CLI", "kimi"
    site = "https://moonshotai.github.io/kimi-cli"
    isolation = "open"
    secrets = ("KIMI_API_KEY", "MOONSHOT_API_KEY")
    ci = "KIMI_API_KEY"
    known_models = (DEFAULT,)
    place = Place(home(".kimi", "mcp.json"), skills=shared_skills)

    def launch(self, session: Session) -> Launch:
        config = write_json(session.folder / "mcp.json", {"mcpServers": {"spectra": stdio(session.server)}})
        argv = [*self.command(), "--print", "--output-format=stream-json", "--mcp-config-file", str(config)]
        if session.model:
            argv += ["-m", session.model]
        return Launch([*argv, "-p", PROMPT])


class Editor(Agent):
    """An agent that lives in a program of its own. It can be connected, and then audits from inside."""

    headless = False

    def installed(self) -> bool:
        path = self.place.path() if self.place.path else None
        return bool(self.binary and programs.which(self.binary)) or bool(path and path.parent.is_dir())


class Cursor(Editor):
    id, name, binary = "cursor", "Cursor", "cursor"
    site = "https://cursor.com/docs/mcp"
    place = Place(home(".cursor", "mcp.json"), ".cursor/mcp.json", skills=home(".cursor", "skills"))


class Devin(Editor):
    id, name = "devin", "Devin Desktop (Windsurf)"
    site = "https://docs.devin.ai/desktop"
    place = Place(lambda: _app_data("devin", "mcp_config.json") if sys.platform == "win32" and _app_data("devin").is_dir()
                  else Path.home() / ".config/devin/mcp_config.json", ".devin/mcp_config.json",
                  skills=home(".config", "devin", "skills"))


class Zed(Editor):
    id, name, binary = "zed", "Zed", "zed"
    site = "https://zed.dev/docs/ai/mcp"
    place = Place(lambda: _app_data("Zed", "settings.json") if sys.platform == "win32"
                  else Path.home() / ".config/zed/settings.json", ".zed/settings.json", ("context_servers",))


class Junie(Editor):
    id, name, binary = "junie", "JetBrains Junie", "junie"
    site = "https://junie.jetbrains.com/docs"
    place = Place(home(".junie", "mcp", "mcp.json"), ".junie/mcp/mcp.json")


class ClaudeDesktop(Editor):
    id, name = "claude-desktop", "Claude Desktop"
    site = "https://claude.ai/download"
    place = Place(lambda: _app_data("Claude", "claude_desktop_config.json"))


class Cline(Editor):
    id, name, binary = "cline", "Cline", "cline"
    site = "https://docs.cline.bot"
    place = Place(home(".cline", "data", "settings", "cline_mcp_settings.json"))


class Custom(Agent):
    """An agent described in your own settings.

    ``command`` is a list. ``{prompt}``, ``{model}``, ``{folder}`` and ``{config}`` (path of a JSON file with
    an ``mcpServers`` table) are filled in for each session.
    """

    isolation = "open"
    known_models = (DEFAULT,)

    def __init__(self, id: str, settings: dict[str, Any]) -> None:
        command = settings.get("command")
        if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
            raise ValueError(f"[agents.{id}] needs `command`, a list of strings.")
        self.id, self.name, self.binary = id, str(settings.get("name", id)), command[0]
        self.rest = command[1:]
        self.stdin = bool(settings.get("stdin"))
        self.secrets = tuple(str(s).upper() for s in settings.get("secrets", []))
        self.known_models = (*(Model(str(m)) for m in settings.get("models", [])), DEFAULT)
        if settings.get("isolation") in ("sealed", "fenced"):
            self.isolation = settings["isolation"]

    def version(self) -> str:
        return ""  # the program may be an interpreter that would answer for itself

    def launch(self, session: Session) -> Launch:
        config = write_json(session.folder / "mcp.json", {"mcpServers": {"spectra": stdio(session.server)}})
        values = {"{prompt}": PROMPT, "{model}": session.model, "{folder}": str(session.folder), "{config}": str(config)}
        argv = [*self.command()]
        for part in self.rest:
            for name, value in values.items():
                part = part.replace(name, value)
            argv.append(part)
        return Launch(argv, PROMPT if self.stdin else "")


BUILT_IN: tuple[type[Agent], ...] = (
    Claude, Codex, Antigravity, Copilot, OpenCode, Kiro, Grok, Droid, Qwen, Gemini, Amp, Kimi, Cursor, Devin, Zed, Junie, Cline,
    ClaudeDesktop,
)


def agents(custom: dict[str, dict[str, Any]] | None = None) -> dict[str, Agent]:
    """Every known agent by id, your own definitions last."""
    found: dict[str, Agent] = {cls.id: cls() for cls in BUILT_IN}
    for name, settings in (custom or {}).items():
        found[name] = Custom(name, settings)
    return found
