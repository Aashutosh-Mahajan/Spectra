"""Git comparison regression. Run directly to time a synthetic 200-file PR."""
from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from spectra_audit.audit import stages
from spectra_audit.core import git
from spectra_audit.core.config import Config


def snapshot(root: Path) -> str:
    def command(*args: str) -> str:
        return subprocess.check_output(["git", "-c", "core.autocrlf=false", *args], cwd=root).decode().strip()

    command("init", "-q")
    command("add", ".")
    return command("write-tree")


def measure(tmp_path: Path, count: int) -> tuple[float, int, int]:
    root = tmp_path / "lib"
    root.mkdir()
    files = [root / f"über {i}.py" for i in range(count)]
    for i, path in enumerate(files):
        path.write_text(f"value = {i}\n", encoding="utf-8", newline="\n")
    tree = snapshot(tmp_path)
    for i, path in enumerate(files):
        path.write_text(f"value = {i + 1}\n", encoding="utf-8", newline="\n")
    # A tree gives git diff exactly the same base without creating any commits.
    with patch.object(git, "merge_base", return_value=tree), patch.object(git, "command", wraps=git.command) as commands:
        start = time.perf_counter()
        result = stages.scan_project(root, Config(offline=True), diff="base")
        seconds = time.perf_counter() - start
    assert result.change.taken == {p.name: [(1, f"value = {i}")] for i, p in enumerate(files)}
    return seconds, commands.call_count, sum("cat-file" in call.args for call in commands.call_args_list)


def test_git_processes_do_not_scale_with_changed_files(tmp_path):
    _, total, blobs = measure(tmp_path, 20)
    assert blobs == 2
    assert total < 15


def test_old_blobs_are_bounded_and_complete(tmp_path):
    for name, data in {"a": b"12345", "b": b"123", "c": b"12", "d": b"x\0", "e": b"4"}.items():
        (tmp_path / name).write_bytes(data)
    tree = snapshot(tmp_path)
    names = ["absent", "a", "b", "c", "e", "bad\nname", "bad\rname"]
    assert dict(git.old_texts(tmp_path, tree, names, limit=4, budget=4)) == {"b": "123", "e": "4"}
    assert dict(git.old_texts(tmp_path, tree, ["d", "c"], limit=4)) == {"c": "12"}


def test_truncated_batch_is_not_used(tmp_path):
    header = b"a" * 40 + b" blob 5\n"
    with patch.object(git, "_cat_file", side_effect=[header, header + b"abc\n"]):
        assert not dict(git.old_texts(tmp_path, "HEAD", ["file"], 100))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        print("seconds, git commands, cat-file commands:", measure(Path(folder), 200))
