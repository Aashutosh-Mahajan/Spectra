"""Finding and starting other programs safely.

Windows looks for a bare program name in the current folder before it looks at
PATH. Spectra is started inside repositories nobody has vetted, so a planted
``git.exe`` would run. Programs are therefore looked up here, in absolute PATH
entries only, and always started by their full path.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

WINDOWS = sys.platform == "win32"
_SHIM = re.compile(r'"%(?:~dp0|dp0%)\\*([^"%]+?\.(?:[cm]?js|exe))"', re.IGNORECASE)


def which(name: str) -> str:
    """Full path of a program, or an empty string. Never looks in the current folder."""
    if os.path.isabs(name):
        return name if os.path.isfile(name) else ""
    if os.path.dirname(name):
        return ""
    endings = [""]
    if WINDOWS:
        endings = [e.lower() for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if e]
        if os.path.splitext(name)[1].lower() in endings:
            endings = [""]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip().strip('"')
        if not os.path.isabs(folder):
            continue
        for ending in endings:
            path = os.path.join(folder, name + ending)
            if os.path.isfile(path) and (WINDOWS or os.access(path, os.X_OK)):
                return path
    return ""


def command(name: str) -> list[str]:
    """How to start a program, or an empty list when it is not installed.

    npm installs ``.cmd`` wrappers on Windows. Those run through cmd.exe, which
    reads ``&``, ``%`` and quotes in arguments as syntax, so the wrapper is
    replaced by the program behind it.
    """
    path = which(name)
    if not path:
        return []
    if not path.lower().endswith((".cmd", ".bat")):
        return [path]
    folder = os.path.dirname(path)
    try:
        text = Path(path).read_text("utf-8", "replace")[:8000]
    except OSError:
        return [path]
    for match in _SHIM.finditer(text):
        target = os.path.normpath(os.path.join(folder, match.group(1)))
        if not os.path.isfile(target) or os.path.basename(target).lower() == "node.exe":
            continue
        if target.lower().endswith(".exe"):
            return [target]
        node = os.path.join(folder, "node.exe")
        node = node if os.path.isfile(node) else which("node")
        return [node, target] if node else [path]
    return [path]


def hidden() -> dict[str, Any]:
    """Popen arguments for a child that opens no window and can be stopped with everything it starts."""
    if WINDOWS:
        return {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def stop(process: subprocess.Popen) -> None:
    """End a process started with :func:`hidden`, and its children."""
    if process.poll() is not None:
        return
    if WINDOWS:
        killer = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "taskkill.exe")
        try:
            subprocess.run([killer, "/T", "/F", "/PID", str(process.pid)], capture_output=True, timeout=20,
                           check=False, creationflags=subprocess.CREATE_NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(3)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.wait(10)
    except subprocess.TimeoutExpired:
        process.kill()
