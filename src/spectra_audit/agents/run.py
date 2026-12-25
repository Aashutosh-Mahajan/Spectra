"""Running one agent session, and finding out how it ended."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from spectra_audit.agents.base import Agent, Session, Signals, cause
from spectra_audit.core import programs
from spectra_audit.core.text import one_line

LEAVE = 25.0             # seconds an agent gets to exit once its work is recorded
LINE_LIMIT = 4_000_000   # bytes of one line of output that are looked at


@dataclass(slots=True)
class Outcome:
    """How a session ended. ``reason`` is empty when the agent simply stopped."""

    reason: str = ""     # missing, login, limit, model, filtered, busy, crash, timeout, stopped
    detail: str = ""     # what the agent said about it
    seconds: float = 0.0
    exit_code: int | None = None
    usage: dict[str, float] = field(default_factory=dict)
    refused: list[str] = field(default_factory=list)


@contextmanager
def cell() -> Iterator[Path]:
    """An empty folder for one session, away from the audited project. Deleted afterwards."""
    folder = Path(tempfile.mkdtemp(prefix="spectra-")).resolve()
    try:
        yield folder
    finally:
        for _ in range(8):  # Windows keeps files locked for a moment after a process ends
            shutil.rmtree(folder, ignore_errors=True)
            if not folder.exists():
                break
            time.sleep(0.25)


def _lines(stream: IO[bytes], take: Callable[[str], None]) -> None:
    with stream:
        while raw := stream.readline(LINE_LIMIT):
            if line := raw.decode("utf-8", "replace").strip():
                take(line)


def run(
    agent: Agent, session: Session, stop: threading.Event | None = None, finished: Callable[[], bool] = lambda: False,
) -> Outcome:
    """Start the agent, wait for it, and stop it when time is up, on request, or when it lingers after its work."""
    stop = stop or threading.Event()
    if not agent.command():
        return Outcome("missing", f"{agent.name} is not installed.")
    launch = agent.launch(session)
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            launch.argv, cwd=session.folder, env=agent.environment(launch.env), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.PIPE if launch.stdin else subprocess.DEVNULL, **programs.hidden(),
        )
    except OSError as exc:
        return Outcome("crash", f"{agent.name} could not be started: {exc.strerror or exc}")

    signals = Signals()
    plain: deque[str] = deque(maxlen=30)    # output that is not an event
    events: deque[str] = deque(maxlen=5)

    def out(line: str) -> None:
        agent.hear(line, signals)
        (events if line.startswith("{") else plain).append(line[:2000])

    readers = [
        threading.Thread(target=_lines, args=(process.stdout, out), daemon=True),
        threading.Thread(target=_lines, args=(process.stderr, lambda line: plain.append(line[:2000])), daemon=True),
    ]
    for reader in readers:
        reader.start()
    if launch.stdin and process.stdin:
        try:
            process.stdin.write(launch.stdin.encode())
            process.stdin.close()
        except OSError:
            pass  # it has already ended; its output says why

    reason = ""
    leave_by = 0.0
    try:
        while process.poll() is None:
            now = time.monotonic()
            if stop.is_set():
                reason = "stopped"
            elif now - started > session.seconds:
                reason = "timeout"
            elif leave_by and now > leave_by:
                break
            if reason:
                break
            if not leave_by and finished():
                leave_by = now + LEAVE
            stop.wait(0.3)
    finally:
        code = process.poll()
        programs.stop(process)
        for reader in readers:
            reader.join(5)

    outcome = Outcome(reason, "", time.monotonic() - started, code, signals.usage, list(dict.fromkeys(signals.refused)))
    if reason == "timeout":
        outcome.detail = f"{agent.name} was still working after {session.seconds // 60} minutes."
    elif not reason and not finished():
        said = [*signals.errors, *plain]
        outcome.reason = next((c for text in reversed(said) if (c := cause(text))), "")
        if not outcome.reason and code:
            outcome.reason = cause("\n".join(events)) or "crash"
        if outcome.reason:
            telling = [t for t in reversed(said) if cause(t) == outcome.reason] or [*reversed(signals.errors), *reversed(plain)]
            outcome.detail = one_line(telling[0], 300) if telling else f"{agent.name} ended with exit code {code}."
    return outcome
