"""Registering Spectra with coding agents, and taking it out again.

An agent's settings belong to the person. They are changed in one place only,
the rest is kept as it is, a copy is saved first, and a file that cannot be
changed safely is left alone in favour of a snippet to paste.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tomlkit

from spectra_audit.agents.base import Agent, Place
from spectra_audit.core.config import user_dir

NAME = "spectra"
SKILL = "spectra-audit"
_SKILL_FILE = Path(__file__).resolve().parent.parent / "skills" / "SKILL.md"


class ConnectError(Exception):
    """Spectra could not be registered. The message says what to do instead."""


class Unsafe(ConnectError):
    """The settings file cannot be edited without losing something."""

    def __init__(self, message: str, path: Path, snippet: str) -> None:
        super().__init__(message)
        self.path, self.snippet = path, snippet


@dataclass(frozen=True)
class Change:
    path: Path
    action: str          # added, updated, unchanged, removed, absent
    backup: Path | None = None
    skill: Path | None = None


# -- what is registered ---------------------------------------------------

def server(shared: bool = False, limit: int = 0) -> list[str]:
    """The command that starts the MCP server. Shared files name the program, your own files the exact interpreter."""
    command = [NAME, "mcp"] if shared else [sys.executable, "-P", "-m", "spectra_audit", "mcp"]
    return [*command, "--limit", str(limit)] if limit else command


def temporary() -> bool:
    """Whether Spectra runs from a throwaway environment, as with ``uvx``. A registration would soon point nowhere."""
    parts = [p.lower() for p in Path(sys.executable).parts]
    return any(p.startswith("archive-v") for p in parts) or ("pipx" in parts and ".cache" in parts)


def entry(agent: Agent, shared: bool = False) -> dict[str, Any]:
    place = agent.where()
    command = server(shared, agent.reply_limit if agent.reply_limit < Agent.reply_limit else 0)
    how = {"command": command} if place.as_list else {"command": command[0], "args": command[1:]}
    kind = {"type": place.extra["type"]} if "type" in place.extra else {}
    return {**kind, **how, **place.extra}


def _where(agent: Agent, root: Path | None) -> tuple[Place, Path]:
    place = agent.where()
    if root is not None:
        if not place.project:
            raise ConnectError(f"{agent.name} has no settings file that a project can share.")
        path = root / place.project
        real = path.resolve()
        if not real.is_relative_to(root.resolve()):
            raise ConnectError(f"{path} leads outside the project, so it was not touched.")
        return place, real
    if place.path is None:
        raise ConnectError(f"{agent.name} has no settings file for one person.")
    path = place.path()
    if path.suffix == ".json" and not path.exists() and path.with_suffix(".jsonc").exists():
        path = path.with_suffix(".jsonc")
    return place, path.resolve()  # follows links, so a dotfiles setup keeps working


def snippet(agent: Agent, root: Path | None = None) -> str:
    """The registration as text to paste."""
    place, path = _where(agent, root)
    value: Any = {NAME: entry(agent, root is not None)}
    for key in reversed(place.key):
        value = {key: value}
    return tomlkit.dumps(value).strip() if path.suffix == ".toml" else json.dumps(value, indent=2)


def _load(path: Path) -> Any:
    try:
        text = path.read_text("utf-8-sig")
    except FileNotFoundError:
        return {}
    if not text.strip():
        return {}
    return tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)


def _get(data: Any, key: tuple[str, ...]) -> Any:
    for part in key:
        data = data.get(part) if isinstance(data, dict) else None
    return data


def registered(agent: Agent, root: Path | None = None) -> bool | None:
    """Whether the agent is set up to start this Spectra. ``None`` when it starts another one."""
    try:
        place, path = _where(agent, root)
        current = _get(_load(path), (*place.key, NAME))
    except (ConnectError, OSError, ValueError):
        return False
    if not isinstance(current, dict):
        return False
    return True if _same(current, entry(agent, root is not None)) else None


def _same(current: Any, wanted: dict[str, Any]) -> bool:
    """Whether an entry does what it should. Additions of the person, such as variables, are theirs to make."""
    return (isinstance(current, dict) and all(current.get(k) == v for k, v in wanted.items())
            and not current.get("disabled") and current.get("enabled") is not False)


# -- editing --------------------------------------------------------------

def _dump_json(data: Any, before: str) -> str:
    """JSON in the style the file already has."""
    indent = re.search(r"\n([ \t]+)\S", before)
    style: int | str = 2
    if indent:
        style = "\t" if indent.group(1).startswith("\t") else min(len(indent.group(1)), 8)
    return json.dumps(data, indent=style, ensure_ascii=False) + "\n"


def _set(data: Any, key: tuple[str, ...], value: dict[str, Any] | None, table: Any) -> None:
    """Put ``value`` at ``key`` in nested tables, or remove what is there."""
    for part in key[:-1]:
        if not isinstance(data.get(part), dict):
            if value is None:
                return
            data[part] = table()
        data = data[part]
    if value is None:
        data.pop(key[-1], None)
    else:
        data[key[-1]] = value


def _cut(text: str, key: tuple[str, ...]) -> str:
    """The TOML text without the tables of an entry. All comments stay, since those below it may be about anything."""
    name = r"\s*\.\s*".join(rf"[\"']?{re.escape(part)}[\"']?" for part in key)
    own = re.compile(rf"\s*\[\s*{name}\s*[.\]]")
    out: list[str] = []
    inside = False
    for row in text.splitlines(keepends=True):
        if re.match(r"\s*\[", row):
            inside = own.match(row) is not None
            if inside:
                continue
        if not inside or row.lstrip().startswith("#") or (not row.strip() and out and out[-1].strip()):
            out.append(row)
    return "".join(out)


def _edited_toml(before: str, key: tuple[str, ...], value: dict[str, Any] | None) -> str:
    if value is None and (after := _cut(before, key)) != before:
        return after
    document = tomlkit.parse(before)
    current = _get(document, key)
    if value is not None and isinstance(current, dict):  # in place, which leaves the comments below it alone
        for name in [n for n in current if n not in value]:
            del current[name]
        for name, item in value.items():
            if current.get(name) != item:
                current[name] = item
    else:
        fresh = None
        if value is not None:
            fresh = tomlkit.table()
            for name, item in value.items():
                fresh.add(name, item)
            fresh.add(tomlkit.nl())
        _set(document, key, fresh, lambda: tomlkit.table(True))
    after = tomlkit.dumps(document)
    comments = [Counter(re.findall(r"(?m)^[ \t]*#.*", text)) for text in (before, after)]
    if comments[0] - comments[1]:
        raise ValueError("comments would be lost")
    return after


def _edited(path: Path, key: tuple[str, ...], value: dict[str, Any] | None) -> tuple[str, str]:
    """The file's text now and with the change, checked to differ in nothing else."""
    before = path.read_text("utf-8-sig") if path.exists() else ""
    if path.suffix == ".toml":
        after = _edited_toml(before, key, value)
        if "\n\n\n" not in before:
            after = re.sub(r"\n{3,}", "\n\n", after)
        was, now = tomllib.loads(before), tomllib.loads(after)
    else:
        was = json.loads(before) if before.strip() else {}
        if not isinstance(was, dict):
            raise ValueError("it does not hold a JSON object")
        now = json.loads(json.dumps(was))
        _set(now, key, value, dict)
        after = _dump_json(now, before)
        now = json.loads(after)
    if _get(now, key) != value:
        raise ValueError("the change did not survive a check")
    for data in (was, now):  # everything else must be equal
        _set(data, key, None, dict)
    if _without_empty(was, key) != _without_empty(now, key):
        raise ValueError("other settings would have changed")
    return before, after


def _without_empty(data: Any, key: tuple[str, ...]) -> Any:
    """Drop tables on the way to ``key`` that hold nothing, since adding an entry creates them."""
    for depth in range(len(key) - 1, 0, -1):
        if _get(data, key[:depth]) == {}:
            _set(data, key[:depth], None, dict)
    return data


def _keep(agent: Agent, name: str, content: bytes) -> Path:
    """Put a copy aside. The ten latest of every agent stay."""
    folder = user_dir() / "backups"
    folder.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        folder.chmod(0o700)
    backup = folder / f"{agent.id}-{time.strftime('%Y%m%d-%H%M%S')}-{name}"
    if not backup.exists():  # two changes within a second: the first copy is the original
        backup.write_bytes(content)
    for old in sorted(folder.glob(f"{agent.id}-*-{name}"))[:-10]:
        old.unlink(missing_ok=True)
    return backup


def _replace(path: Path, text: str, agent: Agent, keep_copy: bool) -> Path | None:
    """Write the file in one step, keeping its permissions, its line ends and a copy of what it was."""
    path.parent.mkdir(parents=True, exist_ok=True)
    before = path.read_bytes() if path.exists() else b""
    backup = _keep(agent, path.name, before) if before and keep_copy else None
    draft = path.with_name(f".{path.name}.spectra-{os.getpid()}")
    try:
        draft.write_text(text, "utf-8", newline="\r\n" if b"\r\n" in before else "\n")
        if path.exists():
            shutil.copymode(path, draft)
        os.replace(draft, path)
    finally:
        if draft.exists():
            draft.chmod(0o600)  # Windows does not delete what is read-only
            draft.unlink()
    return backup


def _change(agent: Agent, root: Path | None, remove: bool) -> Change:
    place, path = _where(agent, root)
    key = (*place.key, NAME)
    wanted = entry(agent, root is not None)
    try:
        current = _get(_load(path), key)
        if current is None and remove:
            return Change(path, "absent")
        if not remove and _same(current, wanted):
            return Change(path, "unchanged")
        action = "removed" if remove else "updated" if current else "added"
        kept = {k: v for k, v in current.items() if k not in ("disabled", "enabled")} if isinstance(current, dict) else {}
        entire = None if remove else {**kept, **wanted}
        if agent.own_command(root):
            backup = _through_agent(agent, entire, current)
            now = _get(_load(path), key)
            if (now is not None) if remove else not _same(now, wanted):
                raise ConnectError(f"{agent.name} accepted the change, but {path} does not show it.")
            return Change(path, action, backup)
        before, after = _edited(path, key, entire)
    except ConnectError:
        raise
    except OSError as exc:
        raise ConnectError(f"{path} could not be read: {exc.strerror or exc}") from None
    except (ValueError, tomlkit.exceptions.TOMLKitError) as exc:
        commented = re.search(r"(?m)^\s*//|/\*", path.read_text("utf-8", "replace"))
        why = "it has comments, which would be lost" if commented else str(exc)
        todo = "Remove the spectra entry from it by hand." if remove else "Add this to it by hand:"
        raise Unsafe(f"{path} was left alone: {why}. {todo}", path, "" if remove else snippet(agent, root)) from None
    try:
        backup = _replace(path, after, agent, keep_copy=root is None and bool(before))
    except OSError as exc:
        raise ConnectError(f"{path} could not be written: {exc.strerror or exc}") from None
    return Change(path, action, backup)


def _through_agent(agent: Agent, wanted: dict[str, Any] | None, current: Any) -> Path | None:
    """Let the agent change a file it writes to itself. Returns the copy of the entry that was there."""
    backup = None
    if current is not None:
        backup = _keep(agent, f"{NAME}.json", json.dumps({NAME: current}, indent=2).encode())
        if agent.tell(agent.removal()) is None:
            raise ConnectError(f"{agent.name} did not remove its old entry for Spectra. Run `{agent.binary} mcp remove {NAME}`.")
    if wanted is not None and agent.tell(agent.registration(wanted)) is None:
        text = f"{agent.name} did not accept the registration. Is it signed in and up to date?"
        if backup:
            again = agent.tell(agent.registration(current)) is not None
            text += " Its old entry is back in place." if again else f" Its old entry is gone. This is a copy: {backup}"
        raise ConnectError(text)
    return backup


# -- skill ----------------------------------------------------------------

def skill_folder(agent: Agent, root: Path | None = None) -> Path | None:
    """Where the agent looks for skills. Shared skills are not written, because the server already explains itself."""
    base = agent.place.skills
    return base() / SKILL if base and root is None else None


def _install_skill(agent: Agent) -> Path | None:
    folder = skill_folder(agent)
    if folder is None:
        return None
    target = folder / "SKILL.md"
    text = _SKILL_FILE.read_text("utf-8")
    if target.exists() and target.read_text("utf-8", "replace") == text:
        return target
    folder.mkdir(parents=True, exist_ok=True)
    target.write_text(text, "utf-8", newline="\n")
    return target


def _remove_skill(agent: Agent, others: list[Agent]) -> Path | None:
    """Delete the skill, unless another connected agent reads the same folder."""
    folder = skill_folder(agent)
    if folder is None or not (folder / "SKILL.md").exists() or any(skill_folder(o) == folder for o in others):
        return None
    (folder / "SKILL.md").unlink()
    if not any(folder.iterdir()):
        folder.rmdir()
    return folder


# -- entry points ---------------------------------------------------------

def connect(agent: Agent, root: Path | None = None, skill: bool = True) -> Change:
    """Register Spectra, for you or (with ``root``) for everyone who works on that project."""
    if root is None and temporary():
        raise ConnectError("Spectra runs from a temporary environment, so agents could not find it later. Install it first, "
                           "for example with `uv tool install spectra-audit`.")
    change = _change(agent, root, remove=False)
    installed = _install_skill(agent) if skill and root is None else None
    return Change(change.path, change.action, change.backup, installed)


def disconnect(agent: Agent, root: Path | None = None, others: list[Agent] | None = None) -> Change:
    """Take the registration out again. ``others`` are agents that stay connected."""
    change = _change(agent, root, remove=True)
    removed = _remove_skill(agent, others or []) if root is None else None
    return Change(change.path, change.action, change.backup, removed)
