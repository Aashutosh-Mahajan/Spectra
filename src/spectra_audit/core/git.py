"""Read-only git access, hardened for repositories you do not trust.

A ``.git/config`` can name programs that git runs (``core.fsmonitor``, external
diff drivers, text converters, filters, the command that fetches missing
objects). Every call here switches those off, and git itself is never taken from
the current folder, so auditing a hostile checkout does not execute anything it
ships.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import threading
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from spectra_audit.core import programs

_SAFE = (
    "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull, "-c", "core.quotepath=false",
    "-c", "diff.external=", "-c", "core.pager=cat", "-c", "color.ui=false", "-c", "core.sshCommand=",
    "-c", "log.showSignature=false", "-c", "log.showRoot=true",
    "-c", "diff.submodule=short",  # otherwise a second git, without these settings, compares inside each submodule
)
STAGED = "--staged"     # in place of a commit: what is about to be committed
WHOLE = (1, 10**9)      # the range that stands for a whole file
MOST_TAKEN = 200        # removed lines that are kept per file, and a hundred times that in all


class GitError(RuntimeError):
    """git failed in a way the user should hear about."""


def command(*args: str) -> list[str]:
    """A git command line with everything a repository could make it run switched off."""
    program = programs.which("git")
    if not program:
        raise GitError("git is not installed or not on PATH.")
    return [program, *_SAFE, *args]


def environment() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return {**env, "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C",
            "GIT_ALLOW_PROTOCOL": "none", "GIT_NO_LAZY_FETCH": "1"}  # a partial clone would fetch what it lacks


def _failure(error: bytes, what: str) -> GitError:
    rows = error.decode("utf-8", "replace").strip().splitlines()
    if any("lazy fetching" in row or "promisor" in row for row in rows):
        return GitError("This clone lacks older versions of its files. Complete it with `git fetch --refetch --no-filter`.")
    return GitError(rows[-1] if rows else f"git {what} failed.")


def run(root: Path, *args: str, timeout: float = 60, check: bool = True) -> str:
    try:
        done = subprocess.run(
            command(*args), cwd=root, env=environment(), capture_output=True, timeout=timeout,
            stdin=subprocess.DEVNULL, check=False, **programs.hidden(),
        )
    except OSError as exc:
        raise GitError(f"git could not be started: {exc.strerror or exc}.") from None
    except subprocess.TimeoutExpired:
        raise GitError(f"git took longer than {timeout:.0f}s.") from None
    if check and done.returncode != 0:
        raise _failure(done.stderr, args[0])
    return done.stdout.decode("utf-8", "replace")


def rows(root: Path, *args: str, timeout: float, attributes: bool = True) -> Iterator[bytes]:
    """The output line by line, without the end of very long lines, so that its size does not matter.

    Without ``attributes``, what ``.gitattributes`` says does not count (git 2.41 and newer).
    """
    env = environment() if attributes else {**environment(), "GIT_ATTR_SOURCE": empty_tree(root)}
    with tempfile.TemporaryFile() as said:
        process = subprocess.Popen(command(*args), cwd=root, env=env, stdout=subprocess.PIPE, stderr=said,
                                   stdin=subprocess.DEVNULL, **programs.hidden())
        timer = threading.Timer(timeout, process.kill)
        timer.start()
        try:
            while row := process.stdout.readline(65_536):
                yield row
                while row and not row.endswith(b"\n"):
                    row = process.stdout.readline(65_536)
            process.wait()
            if not timer.is_alive():
                raise GitError(f"git took longer than {timeout:.0f}s.")
            if process.returncode:
                said.seek(0)
                raise _failure(said.read(), args[0])
        finally:
            timer.cancel()
            process.kill()
            process.stdout.close()
            process.wait()


def _paths(output: str) -> list[str]:
    return [p for p in output.split("\0") if p]


def is_repo(root: Path) -> bool:
    try:
        return run(root, "rev-parse", "--is-inside-work-tree", timeout=10).strip() == "true"
    except GitError:
        return False


def tracked(root: Path) -> list[str]:
    return _paths(run(root, "ls-files", "-z", "--cached"))


def deleted(root: Path) -> list[str]:
    """Files that are gone from the folder although git still lists them."""
    return _paths(run(root, "ls-files", "-z", "--deleted"))


def untracked(root: Path) -> list[str]:
    return _paths(run(root, "ls-files", "-z", "--others", "--exclude-standard"))


def head(root: Path) -> dict[str, str]:
    """Branch, commit, origin and where ``root`` is in the repository, or an empty dict outside of one."""
    try:
        sha = run(root, "rev-parse", "--short=10", "HEAD", timeout=10).strip()
        branch = run(root, "rev-parse", "--abbrev-ref", "HEAD", timeout=10).strip()
        prefix = run(root, "rev-parse", "--show-prefix", timeout=10).strip()
    except GitError:
        return {}
    remote = run(root, "remote", "get-url", "origin", timeout=10, check=False).strip()
    remote = re.sub(r"//[^/@]+@", "//", remote)  # never carry a token that sits in the URL
    return {"commit": sha, "branch": "" if branch == "HEAD" else branch, "remote": remote, "prefix": prefix}


_REF = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./@{}^~+-]*$")


def empty_tree(root: Path) -> str:
    """The id of a tree without files, which every repository knows."""
    return run(root, "hash-object", "-t", "tree", "--stdin").strip()


def merge_base(root: Path, ref: str) -> str:
    """The commit to diff against for ``ref`` (the fork point when there is one)."""
    first = not run(root, "rev-parse", "--verify", "--quiet", "HEAD^{commit}", check=False).strip()
    if ref == STAGED:
        return empty_tree(root) if first else "HEAD"
    if not _REF.match(ref):
        raise GitError(f"{ref!r} is not a valid git ref.")
    if first:
        raise GitError("This repository has no commit yet, so there is nothing to compare with.")
    for name in (ref, f"origin/{ref}"):
        found = run(root, "rev-parse", "--verify", "--quiet", name + "^{commit}", check=False).strip()
        if found:
            base = run(root, "merge-base", found, "HEAD", check=False).strip()
            return base or found
    raise GitError(
        f"Cannot find {ref!r} in this checkout. In CI, fetch history first (actions/checkout with fetch-depth: 0)."
    )


def _no_filters(root: Path) -> list[str]:
    """Settings that switch off the programs a repository may pass its files through."""
    keys = set(_paths(run(root, "config", "-z", "--name-only", "--get-regexp", r"^filter\.", check=False)))
    if any("=" in key for key in keys):  # git would read the name only up to there
        raise GitError("The git settings of this project name a filter that cannot be switched off, so nothing was compared.")
    return [part for key in sorted(keys) for part in ("-c", key + "=")]


HUNK = re.compile(rb"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_ESCAPED = re.compile(r"\\([0-7]{3}|.)")
_ESCAPES = {"a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r"}


def name_in(row: bytes) -> str:
    """The path in a ``---`` or ``+++`` line. Git puts unusual ones in quotes."""
    name = row[4:].decode("utf-8", "replace").rstrip("\r\n").split("\t")[0]
    if name.startswith('"'):
        name = _ESCAPED.sub(lambda m: chr(int(m[1], 8)) if m[1].isdigit() else _ESCAPES.get(m[1], m[1]), name[1:-1])
    return name[2:] if name.startswith(("a/", "b/")) else name


@dataclass(slots=True)
class Change:
    """What was done to the files since a commit."""

    lines: dict[str, list[tuple[int, int]]] = field(default_factory=dict)  # added, edited or shortened ranges per file
    taken: dict[str, list[tuple[int, str]]] = field(default_factory=dict)  # lines that are gone, and where that was
    deleted: list[str] = field(default_factory=list)
    deleted_code: list[str] = field(default_factory=list)  # inside the audit selection
    base: str = ""
    removed: dict[str, list[tuple[int, int]]] = field(default_factory=dict)  # (gap in new file, row in old file)


def _cat_file(root: Path, mode: str, requests: list[bytes]) -> bytes:
    """Ask for all objects at once. A failed command provides no reliable evidence."""
    if not requests:
        return b""
    try:
        done = subprocess.run(
            command("--no-replace-objects", "cat-file", mode), cwd=root, env=environment(),
            input=b"\n".join(requests) + b"\n", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=60, check=False, **programs.hidden(),
        )
    except (OSError, subprocess.TimeoutExpired, GitError):
        return b""
    return done.stdout if done.returncode == 0 else b""


BLOB_BATCH_BYTES = 4 * 2**20


def old_texts(
    root: Path, base: str, paths: Iterable[str], limit: int, budget: int = 32 * 2**20,
) -> Iterator[tuple[str, str]]:
    """Read complete old blobs within both limits. Only the checked object IDs go into the data request."""
    names = [p for p in paths if not any(c in p for c in "\r\n\0")]
    specs = [f"{base}:./{p}".encode() for p in names]
    headers = _cat_file(root, "--batch-check", specs).split(b"\n")
    if len(headers) != len(names) + 1 or headers[-1]:
        return
    selected = []
    used = 0
    for path, header in zip(names, headers[:-1], strict=True):
        match = re.fullmatch(rb"([a-f0-9]{40}|[a-f0-9]{64}) blob ([0-9]{1,20})", header)
        if match and (size := int(match[2])) <= min(limit, budget):
            if selected and used + size > BLOB_BATCH_BYTES:
                yield from _old_batch(root, selected)
                selected, used = [], 0
            budget -= size
            used += size
            selected.append((path, match[1], size, header + b"\n"))
    if selected:
        yield from _old_batch(root, selected)


def _old_batch(root: Path, selected: list[tuple[str, bytes, int, bytes]]) -> Iterator[tuple[str, str]]:
    data = _cat_file(root, "--batch", [oid for _, oid, _, _ in selected])
    at = 0
    for path, _, size, header in selected:
        start = at + len(header)
        end = start + size
        if not data.startswith(header, at) or data[end:end + 1] != b"\n":
            return  # cannot trust any further offsets
        at = end + 1
        if data.find(b"\0", start, end) < 0:
            yield path, data[start:end].decode("utf-8", "replace")


def _hunks(output: Iterable[bytes]) -> Change:
    """Read a diff. The lines of a hunk are counted, since any of them may look like a header."""
    change = Change()
    before = path = ""
    old_line = old = start = new = 0
    room = 100 * MOST_TAKEN
    for row in output:
        if old and row.startswith(b"-"):
            old -= 1
            gone = change.removed.setdefault(path or before, [])
            if room and len(gone) < MOST_TAKEN:
                room -= 1
                gone.append((start, old_line))
            old_line += 1
        elif new and row.startswith(b"+"):
            new -= 1
        elif row.startswith(b"diff --git "):
            before = path = ""
        elif row.startswith(b"--- ") and not before:
            before = name_in(row)
        elif row == b"+++ /dev/null\n" and not path:
            change.deleted.append(before)
        elif row.startswith(b"+++ ") and not path:
            path = name_in(row)
        elif hunk := HUNK.match(row):
            old_line, old, start, new = int(hunk[1]), int(hunk[2] or 1), int(hunk[3]), int(hunk[4] or 1)
            if path:
                # Where lines were only taken out, the two lines around the gap stand for them: a check may be gone.
                change.lines.setdefault(path, []).append((start, start + new - 1) if new else (max(1, start), start + 1))
    change.deleted = [path for path in change.deleted if path not in change.lines]
    return change


def compare(root: Path, ref: str) -> Change:
    """What is different since ``ref``, including uncommitted work.

    What the repository says about its own files, such as ``*.py -diff``, does not count.
    """
    base = merge_base(root, ref)
    diff = [*_no_filters(root), "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color", "--relative", "--text",
            "--ignore-submodules=dirty", "--diff-filter=AMTD"]
    change = _hunks(rows(root, *diff, "-U0", "--inter-hunk-context=0", "--src-prefix=a/", "--dst-prefix=b/", base, "--",
                          timeout=180))
    change.base = base
    for row in _paths(run(root, *diff, "--numstat", "-z", base, "--", timeout=180)):
        added, removed, path = row.split("\t", 2)
        if path not in change.lines and path not in change.deleted and (added, removed) != ("0", "0"):
            change.lines[path] = [WHOLE]
    if ref != STAGED:
        change.lines |= {path: [WHOLE] for path in untracked(root)}
    return change
