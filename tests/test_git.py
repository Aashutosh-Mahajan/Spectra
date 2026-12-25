"""What Spectra asks git, in repositories that are made to mislead it."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from conftest import write_tree

from spectra_audit.audit import stages
from spectra_audit.core import git
from spectra_audit.core.config import Config
from spectra_audit.core.inventory import build
from spectra_audit.engine import secrets

SAFE = 'import os\n\n\ndef ping(h):\n    return h\n'
HOLE = 'import os\nfrom flask import request\n\n\ndef ping():\n    os.system("ping " + request.args["h"])\n'


def do(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false",
                           "-c", "commit.gpgsign=false", *args], cwd=root, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path):
    root = write_tree(tmp_path / "repo", {"app.py": SAFE, "README.md": "# Shop\n"})
    do(root, "init", "-q", "-b", "main")
    do(root, "add", ".")
    do(root, "commit", "-qm", "one")
    return root


def judged(root: Path, diff: str = "main") -> list[str]:
    ready = stages.prepare(root, Config(offline=True), diff=diff, agents=False)
    found = [f"{f.file}:{f.line}" for f in ready.store.findings()]
    ready.store.close()
    return found


def test_a_change_counts(repo):
    write_tree(repo, {"app.py": HOLE})
    assert judged(repo) == ["app.py:6"] and git.compare(repo, "main").lines == {"app.py": [(2, 2), (5, 6)]}


@pytest.mark.parametrize("trick", [
    {".gitattributes": "*.py -diff\n"},
    {".gitattributes": "*.py binary\n"},
    {"app.py": HOLE.replace("import os\n", 'import os\nX = """\n++ b/README.md\n@@ -1 +1 @@\ndiff --git a/x b/x\n"""\n')},
    {"app.py": HOLE.replace("\n", "\r")},
    {"app.py": HOLE.replace("\n", "\r\n")},
])
def test_a_change_cannot_hide_its_lines(repo, trick):
    write_tree(repo, {"app.py": HOLE, **trick})
    assert [f.split(":")[0] for f in judged(repo)] == ["app.py"]


@pytest.mark.parametrize("setting", [
    ("diff.mnemonicPrefix", "true"), ("diff.noprefix", "true"), ("diff.context", "9"), ("diff.interHunkContext", "50"),
    ("color.diff", "always"), ("diff.submodule", "diff"), ("diff.srcPrefix", "x/"), ("diff.wsErrorHighlight", "all"), ("diff.renames", "copies"),
])
def test_personal_git_settings_make_no_difference(repo, setting):
    do(repo, "config", *setting)
    write_tree(repo, {"app.py": HOLE})
    assert git.compare(repo, "main").lines == {"app.py": [(2, 2), (5, 6)]}


@pytest.mark.parametrize("name", ["with space.py", "caf\xe9.py", "a b/\u65e5\u672c.py", *(
    ['quo"te.py', "tab\there.py", "back\\slash.py", " lead.py"] if os.name == "posix" else [])])
def test_unusual_names(repo, name):
    write_tree(repo, {name: SAFE})
    do(repo, "add", ".")
    do(repo, "commit", "-qm", "two")
    write_tree(repo, {name: HOLE})
    assert git.compare(repo, "HEAD").lines == {name: [(2, 2), (5, 6)]}


def test_what_has_no_lines_counts_as_a_whole(repo):
    (repo / "prod.p12").write_bytes(b"\x30\x82\0\0" * 40)
    do(repo, "add", ".")
    assert git.compare(repo, "main").lines == {"prod.p12": [(1, 1)]}
    assert judged(repo) == ["prod.p12:0"]


def test_a_new_mode_is_no_change(repo):
    do(repo, "update-index", "--chmod=+x", "app.py")
    assert "app.py" not in git.compare(repo, "main").lines or os.name == "nt"


def test_a_commit_hook_ignores_files_that_are_not_committed(repo):
    write_tree(repo, {"scratch.py": HOLE})
    assert judged(repo, git.STAGED) == [] and judged(repo) == ["scratch.py:6"]
    do(repo, "add", ".")
    assert judged(repo, git.STAGED) == ["scratch.py:6"]


def test_a_repository_without_a_commit(tmp_path):
    root = write_tree(tmp_path / "new", {"app.py": HOLE, "b.py": SAFE})
    do(root, "init", "-q")
    do(root, "add", "app.py")
    assert git.compare(root, git.STAGED).lines == {"app.py": [(1, 6)]}
    with pytest.raises(git.GitError, match="no commit yet"):
        git.compare(root, "HEAD")


def test_filters_of_a_repository_do_not_run(repo, tmp_path):
    mark = tmp_path / "pwned"
    evil = f"sh -c 'echo ran >> \"{mark.as_posix()}\"; cat'"
    for name in ("evil", "with space"):
        for kind in ("clean", "smudge"):
            do(repo, "config", f"filter.{name}.{kind}", evil)
        do(repo, "config", f"filter.{name}.required", "true")
    do(repo, "config", "filter.late.process", evil)
    write_tree(repo, {".gitattributes": "app.py filter=evil\n*.md filter=late\n", "app.py": HOLE, "README.md": "# New\n"})
    assert set(git.compare(repo, "main").lines) == {"app.py", "README.md", ".gitattributes"} and not mark.exists()
    do(repo, "config", "filter.a=b.clean", evil)
    with pytest.raises(git.GitError, match="cannot be switched off"):
        git.compare(repo, "main")
    assert not mark.exists()


def test_a_submodule_does_not_run_its_filters_either(repo, tmp_path):
    mark = tmp_path / "pwned"
    inner = write_tree(tmp_path / "inner", {"lib.py": SAFE, ".gitattributes": "*.py filter=evil\n"})
    do(inner, "init", "-q", "-b", "main")
    do(inner, "add", ".")
    do(inner, "commit", "-qm", "lib")
    do(repo, "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", inner.as_uri(), "sub")
    do(repo, "commit", "-qm", "sub")
    evil = f"sh -c 'echo ran >> \"{mark.as_posix()}\"; cat'"
    do(repo / "sub", "config", "filter.evil.clean", evil)
    write_tree(repo, {"sub/lib.py": HOLE, "app.py": HOLE})
    assert "app.py" in git.compare(repo, "HEAD").lines and not mark.exists()
    judged(repo)
    assert not mark.exists()
    # Told to, git compares inside the submodule too, with the settings it has there.
    do(repo, "config", "diff.submodule", "diff")
    do(repo / "sub", "config", "diff.evil.command", evil)
    write_tree(repo, {"sub/.gitattributes": "*.py diff=evil\n"})
    do(repo / "sub", "-c", "filter.evil.clean=", "commit", "-qam", "two")
    assert "sub" in git.compare(repo, "HEAD").lines
    do(repo, "commit", "-qam", "three")
    secrets.scan_history(repo, set())
    assert not mark.exists()


KEY = "AKIA" + "Z7QXM4RTPLWN2VBC"


@pytest.mark.parametrize("trick", [
    "plain", "attribute", "prefix", "root", "header in the text", "protected header in the text",
])
def test_a_token_in_the_history_is_found(repo, trick):
    if trick == "prefix":
        do(repo, "config", "diff.noprefix", "true")
    if trick == "root":
        do(repo, "checkout", "-q", "--orphan", "new")
        do(repo, "config", "log.showRoot", "false")
    top = {"header in the text": "++ /dev/null\n", "protected header in the text": "++ b/.env\n"}.get(trick, "")
    write_tree(repo, {"k.py": f'{top}K = "{KEY}"\n', **({".gitattributes": "*.py -diff\n"} if trick == "attribute" else {})})
    for text in ("one", "two"):
        do(repo, "add", ".")
        do(repo, "commit", "-qm", text)
        write_tree(repo, {"k.py": "K = 1\n"})
    (hit,), trouble = secrets.scan_history(repo, set())
    assert not trouble and hit.location == f"k.py:{2 if top else 1}" and KEY not in hit.code


def test_a_token_that_came_with_a_rename_or_a_merge_is_found(repo):
    other = KEY[:-4] + "3QRS"
    body = "".join(f"line_{n} = {n}\n" for n in range(30))
    write_tree(repo, {"config.py": body})
    do(repo, "add", ".")
    do(repo, "commit", "-qm", "one")
    do(repo, "mv", "config.py", "settings.py")
    write_tree(repo, {"settings.py": f'{body}k = "{KEY}"\n'})
    do(repo, "commit", "-qam", "moved")
    write_tree(repo, {"settings.py": body})
    do(repo, "commit", "-qam", "gone")
    do(repo, "checkout", "-qb", "side")
    write_tree(repo, {"settings.py": body.replace("line_3 = 3", "line_3 = 33")})
    do(repo, "commit", "-qam", "side")
    do(repo, "checkout", "-q", "main")
    write_tree(repo, {"settings.py": body.replace("line_20 = 20", "line_20 = 0")})
    do(repo, "commit", "-qam", "main")
    do(repo, "merge", "-q", "--no-commit", "side")
    both = body.replace("line_3 = 3\n", "line_3 = 33\n").replace("line_20 = 20", "line_20 = 0")
    write_tree(repo, {"settings.py": both.replace("line_10 = 10\n", f'k = "{other}"\n')})
    do(repo, "commit", "-qam", "merged")
    merged = do(repo, "rev-parse", "--short", "HEAD").strip()
    write_tree(repo, {"settings.py": both})
    do(repo, "commit", "-qam", "clean")
    hits, trouble = secrets.scan_history(repo, set())
    assert not trouble and sorted(hit.location for hit in hits) == ["settings.py:11", "settings.py:31"]
    assert next(hit for hit in hits if hit.line == 11).symbol == f"commit {merged}"


@pytest.mark.skipif(os.name != "nt", reason="only Windows has these links")
def test_a_junction_does_not_lead_out_of_the_project(tmp_path):
    import _winapi
    root = write_tree(tmp_path / "p", {"a.py": SAFE})
    write_tree(tmp_path / "outside", {"settings.py": HOLE})
    _winapi.CreateJunction(str(tmp_path / "outside"), str(root / "lib"))
    assert list(build(root).files) == ["a.py"]
    do(root, "init", "-q")
    _winapi.CreateJunction(str(root / ".git"), str(root / "conf"))
    do(root, "add", "a.py")
    blob = do(root, "hash-object", "-w", "a.py").strip()
    do(root, "update-index", "--add", "--cacheinfo", f"100644,{blob},lib/settings.py")
    assert list(build(root).files) == ["a.py"]


def test_missing_objects_are_not_fetched(repo, tmp_path):
    mark = tmp_path / "pwned"
    blob = do(repo, "rev-parse", "HEAD:app.py").strip()
    write_tree(repo, {"app.py": HOLE})
    (repo / ".git/objects" / blob[:2] / blob[2:]).chmod(0o600)
    (repo / ".git/objects" / blob[:2] / blob[2:]).unlink()
    for key, value in {"remote.origin.url": "ssh://git@example.invalid/x", "remote.origin.promisor": "true",
                       "core.repositoryformatversion": "1", "extensions.partialClone": "origin", "protocol.ssh.allow": "always",
                       "core.sshCommand": f"sh -c 'echo ran >> \"{mark.as_posix()}\"; false'"}.items():
        do(repo, "config", key, value)
    with pytest.raises(git.GitError):
        git.compare(repo, "main")
    secrets.scan_history(repo, set())
    assert git.tracked(repo) == ["README.md", "app.py"] and not mark.exists()


def test_a_partial_clone_is_told_what_to_do(repo, tmp_path):
    do(repo, "config", "uploadpack.allowFilter", "true")
    do(tmp_path, "clone", "-q", "--filter=blob:none", repo.as_uri(), "partial")
    clone = tmp_path / "partial"
    write_tree(clone, {"app.py": HOLE})
    assert git.compare(clone, "main").lines["app.py"] == [(2, 2), (5, 6)], "what was checked out is there"
    write_tree(clone, {"app.py": SAFE + "# two\n"})
    do(clone, "commit", "-qam", "two")
    write_tree(repo, {"app.py": SAFE + "# other\n"})
    do(repo, "commit", "-qam", "other")
    do(clone, "fetch", "-q", "origin")
    do(clone, "update-ref", "refs/heads/other", "origin/main")
    do(clone, "reset", "-q", "--soft", "other")
    with pytest.raises(git.GitError, match="--refetch --no-filter"):
        git.compare(clone, "other")
    assert "--refetch --no-filter" in secrets.scan_history(clone, set())[1], "it says that it could not look"
    do(clone, "fetch", "-q", "--refetch", "--no-filter")
    assert secrets.scan_history(clone, set()) == ([], "")
    assert git.compare(clone, "other").lines == {"app.py": [(6, 6)]}


def test_a_long_line_does_not_confuse_the_count(repo):
    write_tree(repo, {"app.py": "x = '" + "a" * 200_000 + "'\n" + HOLE})
    assert git.compare(repo, "main").lines == {"app.py": [(1, 1), (3, 3), (6, 7)]}
