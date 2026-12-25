"""Best effort available-memory checks for local parallel work."""

from __future__ import annotations

import os
import sys
from pathlib import Path

GIB = 2**30


def available() -> int | None:
    """Bytes available without swapping, including reclaimable cache where possible."""
    try:
        if sys.platform == "win32":
            import ctypes

            # MEMORYSTATUSEX starts with two DWORDs, followed by seven DWORDLONGs.
            status = (ctypes.c_uint64 * 8)()
            status[0] = ctypes.sizeof(status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return min(status[2], status[4])  # available physical memory and remaining commit
        elif sys.platform.startswith("linux"):
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemAvailable:"):
                    ram = int(line.split()[1]) * 1024
                    group = Path("/sys/fs/cgroup")
                    try:
                        headroom = int((group / "memory.max").read_text()) - int((group / "memory.current").read_text())
                    except (OSError, ValueError):
                        return ram
                    return min(ram, max(0, headroom))
        elif hasattr(os, "sysconf"):
            return os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (AttributeError, OSError, ValueError):
        pass
    return None


def parallelism(requested: int) -> int:
    """Reserve 1 GiB for other work and allow another GiB for each concurrent job."""
    if requested <= 1:
        return 1
    free = available()
    return min(requested, max(1, free // GIB - 1)) if free is not None else 1
