"""What Spectra needs to know about a coding agent to run it."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from spectra_audit.core import programs

# One line of plain ASCII, so no shell or wrapper can garble it. Everything else comes from the server.
PROMPT = "Use the spectra MCP server. Call the spectra_next tool now and do exactly what it returns."
SYSTEM = "You are a code auditor. Work only through the tools of the spectra server."

_SECRET_NAME = re.compile(r"TOKEN|SECRET|PASSW|API_?KEY|ACCESS_KEY|PRIVATE|CREDENTIAL|_PAT$|_AUTH$", re.IGNORECASE)
# Set by an agent for the programs it starts. A nested session must not take them for its own.
_INHERITED = re.compile(r"^(?:CLAUDECODE$|CLAUDE_(?:EFFORT|PID)$|CLAUDE_CODE_|CLAUDE_AGENT_|CLAUDE_PREVIEW|MCP_"
                        r"|CODEX_(?:SANDBOX|THREAD|CI))")
_KEPT = re.compile(r"^CLAUDE_CODE_(?:OAUTH_TOKEN|USE_\w+|SKIP_\w+_AUTH|GIT_BASH_PATH)$")


@dataclass(frozen=True)
class Model:
    id: str
    name: str = ""
    note: str = ""


@dataclass(slots=True)
class Session:
    """One piece of work for an agent."""

    folder: Path        # empty and disposable; the agent starts here and never sees the project folder
    server: list[str]   # starts the MCP server that holds the assignment
    model: str = ""
    effort: str = ""
    seconds: int = 900


@dataclass(slots=True)
class Launch:
    argv: list[str]
    stdin: str = ""
    env: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class Signals:
    """What an agent's output told about the session."""

    usage: dict[str, float] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Place:
    """Where an agent reads its MCP servers from."""

    path: Callable[[], Path] | None = None      # for you, on this computer
    project: str = ""                           # for everyone who works on the repository
    key: tuple[str, ...] = ("mcpServers",)
    extra: dict[str, Any] = field(default_factory=dict)
    skills: Callable[[], Path] | None = None    # folder that holds your skills
    as_list: bool = False                       # command and arguments in one list


class Agent:
    """A coding agent. Subclasses hold only what differs from the others."""

    id = ""
    name = ""
    binary = ""
    site = ""
    # sealed: only Spectra's tools exist in a session. fenced: the agent has others but refuses to use them.
    # open: it could run commands on this machine, so the audited code must be trusted.
    isolation = "sealed"
    tested = False                      # run end to end by the people who made Spectra
    headless = True                     # False: can only be connected
    efforts: tuple[str, ...] = ()
    reply_limit = 20_000                # bytes of one tool reply that surely reach the model
    known_models: tuple[Model, ...] = ()
    secrets: tuple[str, ...] = ()       # variables that sign the agent in
    ci: str = ""                        # how to sign in on a build server
    place = Place()
    hint = ""                           # said when it is connected
    note = ""                           # shown beside its name when choosing

    def command(self) -> list[str]:
        return programs.command(self.binary) if self.binary else []

    def installed(self) -> bool:
        return bool(self.command())

    def tell(self, args: list[str], timeout: float = 30, said: str = "", extra: dict[str, str] | None = None) -> str | None:
        """Run one of the agent's own commands and give it ``said`` as input. Its output, or ``None`` when it failed."""
        command = self.command()
        if not command:
            return None
        try:
            given: dict[str, Any] = {"input": said.encode()} if said else {"stdin": subprocess.DEVNULL}
            done = subprocess.run([*command, *args], **given, capture_output=True, timeout=timeout,
                                  env=self.environment(extra), check=False, **programs.hidden())
        except (OSError, subprocess.TimeoutExpired):
            return None
        return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None

    def ask(self, *args: str, timeout: float = 30) -> str:
        return self.tell(list(args), timeout) or ""

    def version(self) -> str:
        match = re.search(r"\d+\.\d+(?:\.\d+)?[\w.-]*", self.ask("--version", timeout=15))
        return match.group(0) if match else ""

    # -- registration -----------------------------------------------------

    def where(self) -> Place:
        """The settings that name MCP servers."""
        return self.place

    def own_command(self, root: Path | None) -> bool:
        """Whether the agent must make the change itself, because it keeps rewriting that file."""
        return False

    def registration(self, entry: dict[str, Any]) -> list[str]:
        """What makes the agent add this entry. Only for agents with a command of their own."""
        raise NotImplementedError

    def removal(self) -> list[str]:
        raise NotImplementedError

    def models(self) -> list[Model]:
        """Models to offer. The person can always type another id."""
        return list(self.known_models)

    def launch(self, session: Session) -> Launch:
        raise NotImplementedError

    # -- environment ------------------------------------------------------

    def keeps(self, name: str) -> bool:
        """Whether a secret-looking variable belongs to this agent."""
        return any(fnmatch.fnmatchcase(name.upper(), pattern) for pattern in self.secrets)

    def environment(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        """This process's environment without other tools' credentials and without marks of an outer session."""
        env = {
            name: value for name, value in os.environ.items()
            if (not _INHERITED.match(name) or _KEPT.match(name)) and (not _SECRET_NAME.search(name) or self.keeps(name))
        }
        return {**env, "NO_COLOR": "1", **(extra or {})}

    # -- output -----------------------------------------------------------

    def hear(self, line: str, signals: Signals) -> None:
        """Take usage and errors from one line of output."""
        if not line.startswith("{"):
            return
        try:
            event = json.loads(line)
        except ValueError:
            return
        if isinstance(event, dict):
            read_event(event, signals)


def _number(data: dict[str, Any], *names: str) -> float:
    return next((float(data[n]) for n in names if isinstance(data.get(n), int | float)), 0.0)


def read_event(event: dict[str, Any], signals: Signals) -> None:
    """Usage and errors from the event shapes agents print. Unknown events are ignored."""
    kind = str(event.get("type") or event.get("event") or "")
    body = event["result"] if isinstance(event.get("result"), dict) else event
    if kind in ("result", "turn.completed"):
        usage = next((body[k] for k in ("usage", "stats") if isinstance(body.get(k), dict)), {})
        cached = _number(usage, "cache_read_input_tokens", "cached_input_tokens", "cache_read_tokens", "cached")
        fresh = _number(usage, "input_tokens")
        if "cache_read_input_tokens" in usage or "cache_read_tokens" in usage:  # these count cached input apart
            fresh += cached + _number(usage, "cache_creation_input_tokens")
        found = {"input_tokens": fresh, "cached_tokens": cached, "output_tokens": _number(usage, "output_tokens"),
                 "cost_usd": _number(body, "total_cost_usd")}
        for name, value in found.items():
            if value:
                signals.usage[name] = signals.usage.get(name, 0) + value
        if body.get("is_error") or str(body.get("status", "")).upper() in ("ERROR", "FAILED", "FAILURE"):
            signals.errors.append(_text(body) or str(body.get("subtype") or body.get("status")))
        for refused in body.get("permission_denials") or body.get("denied_actions") or []:
            if isinstance(refused, dict):
                signals.refused.append(str(refused.get("tool_name") or refused.get("display_name") or "a tool"))
    elif kind in ("error", "turn.failed", "session.error"):
        signals.errors.append(_text(event) or kind)


def _text(value: Any) -> str:
    """The message inside an error, however deep it is wrapped."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, dict):
        for name in ("message", "result", "error", "response", "detail"):
            if name in value and (text := _text(value[name])):
                return text
    return ""


# Why a session ended without finishing. Ordered: the first match wins. Some agents mix their own prose into the
# output, so these are phrases of error messages and not single words such as "unauthorized".
_CAUSES = [
    ("busy", r"(?:tokens|requests) per (?:min|sec)|per[ -]minute"),  # these limits pass in a moment
    ("limit", r"(?:hit|reached|exceeded) (?:your|its) (?:[\w-]+ ){0,3}(?:limit|quota)"
              r"|(?:usage|session|hour|daily|weekly|monthly|spending|plan) limit (?:reached|exceeded|hit)"
              r"|quota (?:exceeded|reached|will reset)|premium requests? (?:allowance|quota|limit)"
              r"|out of (?:extra )?(?:usage|credits)|insufficient[ _](?:credits|quota|balance)|credit balance is"
              r"|RESOURCE_EXHAUSTED"),
    ("model", r"model[^.\n]{0,80}(?:not found|not supported|does not exist|not available|no access|not have access)"
              r"|(?:unknown|invalid|unsupported) model|issue with the selected model"),
    ("login", r"not (?:logged|signed) in|\brun [`'/\w -]{0,30}\blog ?in\b|log ?in (?:again|required|first)|401 unauthori[sz]ed"
              r"|(?:status|error|code)\W{0,3}401\b|invalid (?:api|x-api)[ -]?key|authenticat\w+ (?:failed|error|required)"
              r"|Error authenticating|IneligibleTier|no (?:api key|credentials) |OAuth token (?:has )?expired|refresh token"
              r"|missing api key|API key not (?:found|valid)"),
    ("filtered", r"blocked by (?:[\w-]+ ){0,3}(?:safety|content) (?:[\w-]+ )?(?:filters?|polic\w+|settings)"
                 r"|content[_ -]filter(?:ed|_error| triggered)|violat(?:e|es|ing) (?:our|the|its|\w+'s) (?:[\w-]+ )?usage polic"
                 r"|flagged (?:for|as) (?:possible|potential\w*)|finish_?reason\W{1,4}SAFETY"),
    ("busy", r"rate.?limit(?:ed\b|_| (?:reached|exceeded|hit|error))|too many requests|overloaded|at capacity"
             r"|temporarily unavailable|(?:status|error|code|http)\W{0,3}(?:429|500|502|503|504|529)\b"
             r"|connection (?:error|refused|reset)|ECONN\w+|ETIMEDOUT|network error|fetch failed"),
]
_CAUSES_RE = [(name, re.compile(pattern, re.IGNORECASE)) for name, pattern in _CAUSES]


def cause(text: str) -> str:
    """``limit``, ``model``, ``login``, ``filtered``, ``busy`` or an empty string."""
    return next((name for name, rx in _CAUSES_RE if rx.search(text)), "")


# -- helpers for definitions ----------------------------------------------

def shared_skills() -> Path:
    """The skills folder several agents read."""
    return Path.home() / ".agents/skills"


def home(*parts: str, env: str = "", default: str = "") -> Callable[[], Path]:
    """A path under the home folder, or under the folder an environment variable names."""
    def path() -> Path:
        base = os.environ.get(env, "") if env else ""
        return Path(base, *parts) if base else Path(Path.home(), *filter(None, default.split("/")), *parts)
    return path


def write_json(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), "utf-8")
    return path


def read_json(path: Path) -> dict[str, Any]:
    """A settings file, or an empty table when it is missing or not plain JSON."""
    try:
        data = json.loads(path.read_text("utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def flat(table: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Nested tables as one table with dotted names."""
    out: dict[str, Any] = {}
    for key, value in table.items():
        out.update(flat(value, f"{prefix}{key}.") if isinstance(value, dict) else {prefix + key: value})
    return out


def stdio(server: list[str], **extra: Any) -> dict[str, Any]:
    """The usual way to write down a local MCP server."""
    return {"command": server[0], "args": server[1:], **extra}


def toml_value(value: Any) -> str:
    """A TOML literal for ``-c key=value`` options. JSON strings and lists are valid TOML."""
    text = json.dumps(value)
    tomllib.loads(f"x = {text}")
    return text
