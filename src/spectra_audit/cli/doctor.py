"""``spectra doctor``: is everything in place, and does the server answer?"""

from __future__ import annotations

import json
import platform
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from importlib import metadata
from pathlib import Path

from spectra_audit import __version__
from spectra_audit.agents import connect as link
from spectra_audit.agents.base import Agent
from spectra_audit.core import config, git, programs
from spectra_audit.core.text import one_line

Line = tuple[str, str, str]  # ok | warn | bad, what, details
PATIENCE = 60                # seconds the server has to answer


def _install() -> Line:
    text = f"{__version__} on Python {platform.python_version()}, {sys.executable}"
    if link.temporary():
        return "warn", "Spectra", f"{text}. This is a temporary environment: install Spectra before you connect agents."
    return "ok", "Spectra", text


def _git() -> Line:
    if not programs.which("git"):
        return "warn", "git", "not found. Spectra works, but cannot follow .gitignore, compare branches or search the history."
    found = subprocess.run(git.command("--version"), capture_output=True, text=True, timeout=15, check=False)
    return "ok", "git", found.stdout.strip().removeprefix("git version ")


def server() -> Line:
    """Start the MCP server the way an agent does, and ask for its tools."""
    command = link.server()
    began = time.monotonic()
    asked = [
        {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                     "clientInfo": {"name": "spectra-doctor", "version": __version__}}},
        {"method": "notifications/initialized"}, {"id": 2, "method": "tools/list", "params": {}},
    ]
    pipe, pool = subprocess.PIPE, ThreadPoolExecutor(1)
    process = subprocess.Popen(command, stdin=pipe, stdout=pipe, stderr=pipe, **programs.hidden())
    try:
        # The pipe stays open until the answer is there: the server leaves when its input ends.
        for message in asked:
            process.stdin.write((json.dumps({"jsonrpc": "2.0", **message}) + "\n").encode())
        process.stdin.flush()
        tools = pool.submit(_answer, process, 2).result(timeout=PATIENCE)
        return "ok", "MCP server", f"answers in {time.monotonic() - began:.1f} s with {len(tools['tools'])} tools"
    except (OSError, ValueError, KeyError, TimeoutError):
        programs.stop(process)  # which also ends the wait for its answer
        said = process.stderr.read().decode("utf-8", "replace").strip().splitlines()
        return "bad", "MCP server", f"does not answer. {one_line(said[-1], 200) if said else 'It said nothing.'}"
    finally:
        programs.stop(process)
        pool.shutdown(wait=False)


def _answer(process: subprocess.Popen, number: int) -> dict:
    for line in process.stdout:
        message = json.loads(line)
        if message.get("id") == number:
            return message["result"]
    raise ValueError("the server ended")


def _agent(agent: Agent) -> Line:
    version = agent.version()
    if not agent.command():
        text = "audits run from inside it" if not agent.headless else \
            f"no `{agent.binary}` command, so audits only run from inside it"
    else:
        text = version or "installed"
    state = link.registered(agent)
    text += {True: ", connected", None: ", connected to another Spectra (run `spectra connect` again)",
             False: f", not connected (`spectra connect {agent.id}`)" if not agent.command() else ", not connected"}[state]
    return "warn" if state is None else "ok", agent.name, text


def _records() -> Line:
    folder = config.user_dir()
    try:
        folder.mkdir(parents=True, exist_ok=True)
        probe = folder / ".probe"
        probe.write_text("", "utf-8")
        probe.unlink()
    except OSError as exc:
        return "bad", "Records", f"{folder} cannot be written to ({exc.strerror}). Set SPECTRA_HOME to another folder."
    return "ok", "Records", str(folder)


def _advisories() -> Line:
    try:
        socket.create_connection(("api.osv.dev", 443), 5).close()
    except OSError:
        return "warn", "osv.dev", "cannot be reached, so vulnerable dependencies are not found"
    return "ok", "osv.dev", "reachable, for known vulnerabilities in dependencies"


def _pdf() -> Line:
    from spectra_audit.report.pdf import browser

    found = browser()
    return "ok", "PDF", found or "no Chrome, Edge or Chromium, so reports come as HTML and Markdown only"


def _old_version() -> Line | None:
    """Spectra 1 was a package called `spectra`. Whoever removes it later removes the command of this version with it."""
    try:
        old = metadata.distribution("spectra")
    except metadata.PackageNotFoundError:
        return None
    if not any(e.name == "spectra" and e.value.startswith("cli:") for e in old.entry_points):
        return None  # an unrelated package has the same name
    return "warn", "Spectra 1", (f"version {old.version} is still installed in this environment. Run `pip uninstall spectra`, "
                                 "then install this version again.")


def _old_key(cwd: Path) -> Line | None:
    """Spectra 1 stored an API key in the project. The file is only named here, never read."""
    old = cwd / ".spectra" / ".env"
    if not old.is_file():
        return None
    return "warn", "Old API key", (f"{old} was written by Spectra 1 and holds an API key. It is no longer used: revoke the key, "
                                   "then delete the file.")


def examine(agents: Iterable[Agent], cwd: Path) -> Iterator[Line]:
    """Every check, in a fixed order. They run side by side."""
    here = [a for a in agents if a.installed()]
    checks: list[Callable[[], Line | None]] = [_install, _git, server, *(lambda a=a: _agent(a) for a in here), _records,
                                               _advisories, _pdf, _old_version, lambda: _old_key(cwd)]
    with ThreadPoolExecutor(8) as pool:
        for line in pool.map(lambda check: check(), checks):
            if line:
                yield line
    if not any(a.headless and a.command() for a in here):
        yield "warn", "Agents", "none that Spectra can start. `spectra scan` works without one."
