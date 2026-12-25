"""A helper process that parses every larger file first.

The parser needs little for code, but hours and gigabytes for some texts that are
none, and nothing can stop it from inside the program. A process can be ended,
and this one ends itself. Only what it got through is parsed again by the scan.
"""

from __future__ import annotations

import atexit
import contextlib
import ctypes
import faulthandler
import os
import subprocess
import sys
from pathlib import Path

from spectra_audit.core import programs

SMALL = 1_000           # bytes that cannot take long
PACE = 150_000          # bytes a second, after a first second. Code takes a tenth of that time.
START = f"import sys; sys.path.append({str(Path(__file__).parents[2])!r}); from {__name__} import main; main()"
MEMORY = 512 * 2**20    # bytes; the tree of a very large file has a fifth of that


class _Helper:
    def __init__(self) -> None:
        self.process: subprocess.Popen | None = None
        self.owner = 0
        self.works = True

    def _start(self) -> None:
        self.owner = os.getpid()
        try:
            self.process = subprocess.Popen([sys.executable, "-P", "-c", START], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=subprocess.DEVNULL, **programs.hidden())
            self.works = self.process.stdout.readline() == b"ready\n"
        except OSError:
            self.works = False

    def parses(self, lang: str, raw: bytes) -> bool:
        """Whether the text can be parsed with little time and memory. Without a helper nobody knows, so the answer is no."""
        if len(raw) <= SMALL:
            return True
        if self.works and (self.process is None or self.owner != os.getpid()):  # a forked copy must not share the pipes
            self._start()
        if not self.works:
            return False
        try:
            self.process.stdin.write(f"{lang} {len(raw)}\n".encode() + raw)
            self.process.stdin.flush()
            if self.process.stdout.readline() == b"ok\n":
                return True
        except OSError:
            pass
        self.close()
        return False

    def close(self) -> None:
        process, self.process = self.process, None
        if process is None or self.owner != os.getpid():
            return
        process.kill()
        process.stdout.close()
        try:
            process.stdin.close()
        except OSError:  # it was gone before it had read everything
            pass
        process.wait()


helper = _Helper()
atexit.register(helper.close)


def _limit_memory() -> None:
    """Let the system refuse more memory, which ends this process. Without that, as on macOS, only the time is limited."""
    if os.name == "posix":
        import resource

        with contextlib.suppress(OSError, ValueError):
            resource.setrlimit(resource.RLIMIT_DATA, (MEMORY, MEMORY))
        return
    size, number = ctypes.c_size_t, ctypes.c_uint32
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION: times, flags, working set, processes, affinity, priority, I/O counts, memory
    fields = [ctypes.c_int64] * 2 + [number, size, size, number, size, number, number] + [ctypes.c_uint64] * 6 + [size] * 4
    limits = type("Limits", (ctypes.Structure,), {"_fields_": [(f"f{n}", kind) for n, kind in enumerate(fields)]})()
    limits.f2, limits.f15 = 0x100, MEMORY  # JOB_OBJECT_LIMIT_PROCESS_MEMORY and its value
    kernel = ctypes.WinDLL("kernel32")
    kernel.CreateJobObjectW.restype = kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.SetErrorMode(0x3)  # no message box when the process ends that way
    job = ctypes.c_void_p(kernel.CreateJobObjectW(None, None))
    kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
    kernel.AssignProcessToJobObject(job, ctypes.c_void_p(kernel.GetCurrentProcess()))


def main() -> None:
    """Answer ``ok`` for every text that could be parsed, or end."""
    from tree_sitter import Parser

    from spectra_audit.engine.syntax import _language

    _limit_memory()
    source, answers = sys.stdin.buffer, sys.stdout.buffer
    answers.write(b"ready\n")
    answers.flush()
    with open(os.devnull, "w") as nowhere:
        while header := source.readline().split():
            raw = source.read(int(header[1]))
            parser = Parser(_language(header[0].decode()))
            faulthandler.dump_traceback_later(1 + len(raw) / PACE, exit=True, file=nowhere)  # also while the parser is busy
            parser.parse(raw)
            faulthandler.cancel_dump_traceback_later()
            answers.write(b"ok\n")
            answers.flush()

