"""Windows process-tree measurements. Install dev dependencies and psutil.

Run one case per fresh interpreter, e.g. python tools/memory.py large
Peak is the kernel job's high-water mark for private committed bytes. Sampled
working sets can count shared pages more than once. Setup is outside the timer.
"""
import ctypes as c
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
MIB = 2**20
SIZES = {"small": 100, "medium": 1000, "large": 5000}
CASES = (*SIZES, "limits", "pr", "audit1", "audit2", "audit4", "harbor", "relay")


def constrain():
    """Assign this interpreter before creating children. Never continue without the limit."""
    size, word = c.c_size_t, c.c_uint32
    fields = [c.c_int64] * 2 + [word, size, size, word, size, word, word] + [c.c_uint64] * 6 + [size] * 4
    limits = type("Limits", (c.Structure,), {"_fields_": [(f"f{i}", t) for i, t in enumerate(fields)]})()
    limits.f2, limits.f7, limits.f16 = 0x200 | 0x20 | 0x2000, 0x4000, 2048 * MIB
    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = kernel.GetCurrentProcess.restype = c.c_void_p
    job = c.c_void_p(kernel.CreateJobObjectW(None, None))
    if not (job and kernel.SetInformationJobObject(job, 9, c.byref(limits), c.sizeof(limits))
            and kernel.AssignProcessToJobObject(job, c.c_void_p(kernel.GetCurrentProcess()))):
        raise c.WinError(c.get_last_error())

    def peak():
        if not kernel.QueryInformationJobObject(job, 9, c.byref(limits), c.sizeof(limits), None):
            raise c.WinError(c.get_last_error())
        return round(limits.f18 / MIB, 1)

    return peak


def watch(stop, stats):
    import psutil

    main = psutil.Process()
    roles = {main.pid: "main"}
    while not stop.is_set():
        if psutil.virtual_memory().available < 768 * MIB:
            os._exit(74)
        totals, counts = Counter(), Counter()
        rss = 0
        for proc in [main, *main.children(recursive=True)]:
            try:
                if proc.pid not in roles:
                    cmd = " ".join(proc.cmdline())
                    roles[proc.pid] = next((label for term, label in (
                        ("git.exe", "git"), ("engine.probe", "parser"), ("fake_agent.py", "fake"),
                        ("spectra_audit mcp", "mcp"), ("multiprocessing", "scan"),
                    ) if term in cmd), "other")
                mem = proc.memory_info()
                totals[roles[proc.pid]] += mem.private
                counts[roles[proc.pid]] += 1
                rss += mem.rss
            except psutil.Error:
                continue
        stats["rss"] = max(stats.get("rss", 0), round(rss / MIB, 1))
        stats["scan_processes"] = max(stats.get("scan_processes", 0), counts["scan"])
        stats["mcp_processes"] = max(stats.get("mcp_processes", 0), counts["mcp"])
        for role, value in totals.items():
            stats[role] = max(stats.get(role, 0), round(value / MIB, 1))
        stop.wait(0.05)


def project(root, case):
    if case in ("harbor", "relay"):
        shutil.copytree(ROOT / "bench" / "projects" / case, root)
        return
    root.mkdir()
    if case == "pr":
        def git(*args):
            return subprocess.check_output(["git", "-c", "core.autocrlf=false", *args], cwd=root).decode().strip()

        git("init", "-q")
        paths = [root / f"change{i}.py" for i in range(200)]
        for i, path in enumerate(paths):
            path.write_text(f"value = {i}\n#" + "a " * 60000 + "\n", newline="\n")
        git("add", ".")
        tree = git("write-tree")
        for i, path in enumerate(paths):
            path.write_text(f"value = {i+1}\n", newline="\n")
        return tree
    if case.startswith("audit"):
        for i in range(4):
            (root / f"view{i}.py").write_text(
                f"def view{i}(request):\n    return request.args.get('order')\n"
                + "# account permission check\n" * 10 + "#\n" * 690,
                newline="\n")
        return
    if case == "limits":
        for i, size in enumerate([595000, 596000, 1490000, 1499000]):
            (root / f"limit{i}.py").write_text(("total = total + 1  # update counter\n" * 45000)[:size], newline="\n")
        return
    (root / "a.py").write_text('@app.get("/orders")\ndef orders(status: str):\n    return a_service.search_orders(status)\n')
    (root / "a_service.py").write_text('def search_orders(status):\n    return conn.execute("SELECT " + status)\n')
    for i in range(SIZES[case] - 2):
        text = f"def calculate_{i}(items):\n    total = 0\n"
        text += "".join(f"    total += items[{j}] * {j+1}  # weighted contribution to the running balance\n" for j in range(34))
        (root / f"item{i:05}.py").write_text(text + "    return total\n", newline="\n")


def run(root, case, tree):
    from spectra_audit.audit import stages
    from spectra_audit.core import git
    from spectra_audit.core.config import Config

    if case.startswith("audit"):
        from spectra_audit.agents.catalog import Custom
        from spectra_audit.audit.run import Audit, Worker
        from spectra_audit.report import load

        jobs = int(case[-1])
        ready = stages.prepare(root, Config(offline=True, depth="quick", jobs=jobs))
        command = [sys.executable, str(ROOT / "tests" / "fake_agent.py"), "{config}", "{model}"]
        worker = Worker(Custom("fake", {"name": "Fake", "command": command}), "good")
        try:
            audit = Audit(ready.store, worker, jobs=jobs, fresh=True)
            halt = audit.conduct()
            report = load(ready.store, ready.run_id)
            if halt or not report.complete or len(ready.units) < 4:
                raise RuntimeError((halt, len(ready.units), [(u.id, u.status, u.note) for u in report.units]))
            return report.findings + report.refuted + report.suppressed, report.notes, len(ready.units), audit.jobs
        finally:
            ready.store.close()
    with patch.object(git, "merge_base", return_value=tree):
        scan = stages.scan_project(root, Config(offline=True), diff="base" if tree else "")
    if tree:
        assert len(scan.change.taken) == 200
    if case in SIZES:
        assert len(scan.inventory.files) == SIZES[case]
        assert any(len({s.file for s in f.trace} | {f.file}) > 1 for f in scan.result.findings)
    return scan.result.findings + scan.result.unlisted, scan.result.notes, len(scan.inventory.files), None


def main(case):
    peak = constrain()
    import psutil  # Fail before setup if the sampling dependency is missing.

    if psutil.virtual_memory().available < 1024 * MIB:
        raise SystemExit("Wait for at least 1 GiB of available memory.")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        os.environ["SPECTRA_HOME"] = str(Path(tmp) / "home")
        tree = project(root, case)
        stats, stop = {"available_at_start": round(psutil.virtual_memory().available / MIB, 1)}, threading.Event()
        monitor = threading.Thread(target=watch, args=(stop, stats), daemon=True)
        monitor.start()
        start = time.perf_counter()
        hits, notes, count, jobs = run(root, case, tree)
        elapsed = time.perf_counter() - start
        stop.set()
        monitor.join()
        rows = [f.to_dict() for f in hits]
        for row in rows:
            if case.startswith("audit"):
                row.pop("id", None)  # allocation order depends on which session finished first
        payload = [sorted(json.dumps(row, sort_keys=True) for row in rows), notes]
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        print(json.dumps(dict(case=case, peak=peak(), seconds=round(elapsed, 3), samples=stats, count=count, jobs=jobs,
                              findings=len(rows), notes=len(notes), digest=digest)), flush=True)


if __name__ == "__main__":
    if sys.platform != "win32":
        raise SystemExit("This recorder needs Windows Job Objects.")
    if len(sys.argv) != 2 or sys.argv[1] not in CASES:
        raise SystemExit("Choose one of " + ", ".join(CASES))
    main(sys.argv[1])


