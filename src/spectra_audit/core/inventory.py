"""What is in the repository, what will be audited, and what was left out and why."""

from __future__ import annotations

import hashlib
import os
import re
import sys
from collections import Counter, OrderedDict
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from spectra_audit.core import git, paths
from spectra_audit.core.models import FileInfo

MAX_BYTES = 1_500_000
MAX_LOCKFILE_BYTES = 25_000_000
TEXT_CACHE_BYTES = 4 * 2**20

LANG_BY_EXT = {
    ".py": "python", ".pyi": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
    ".vue": "vue", ".svelte": "svelte", ".astro": "astro",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "groovy",
    ".go": "go", ".rs": "rust", ".php": "php", ".phtml": "php", ".rb": "ruby", ".erb": "erb", ".rake": "ruby",
    ".cs": "csharp", ".cshtml": "razor", ".razor": "razor", ".vb": "vb", ".fs": "fsharp",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".m": "objc", ".mm": "objc", ".swift": "swift", ".dart": "dart", ".ex": "elixir", ".exs": "elixir",
    ".erl": "erlang", ".clj": "clojure", ".lua": "lua", ".pl": "perl", ".pm": "perl", ".r": "r",
    ".sol": "solidity", ".vy": "vyper", ".zig": "zig", ".nim": "nim",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".fish": "shell", ".ps1": "powershell", ".psm1": "powershell",
    ".bat": "batch", ".cmd": "batch",
    ".sql": "sql", ".prisma": "prisma", ".graphql": "graphql", ".gql": "graphql", ".proto": "protobuf",
    ".html": "html", ".htm": "html", ".ejs": "ejs", ".hbs": "handlebars", ".mustache": "handlebars",
    ".jinja": "jinja", ".jinja2": "jinja", ".j2": "jinja", ".twig": "twig", ".pug": "pug", ".jsp": "jsp",
    ".tf": "terraform", ".hcl": "terraform", ".bicep": "bicep",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".jsonc": "json", ".toml": "toml", ".ini": "ini",
    ".cfg": "ini", ".conf": "conf", ".xml": "xml", ".properties": "properties", ".gradle": "groovy",
    ".md": "markdown", ".mdx": "markdown", ".rst": "text", ".txt": "text",
    ".css": "css", ".scss": "css", ".sass": "css", ".less": "css",
    ".ipynb": "notebook", ".csproj": "xml", ".vbproj": "xml", ".fsproj": "xml", ".config": "xml",
    ".props": "xml", ".plist": "xml", ".rules": "firebase",
}

LANG_BY_NAME = {
    "dockerfile": "dockerfile", "containerfile": "dockerfile", "makefile": "make", "gnumakefile": "make",
    "jenkinsfile": "groovy", "vagrantfile": "ruby", "gemfile": "ruby", "rakefile": "ruby", "podfile": "ruby",
    "procfile": "text", "caddyfile": "conf", "nginx.conf": "conf", "go.mod": "gomod", "go.sum": "text",
    "pipfile": "toml", "cargo.lock": "toml", "poetry.lock": "toml", "uv.lock": "toml", "gemfile.lock": "text",
    "yarn.lock": "text", "composer.lock": "json", "pipfile.lock": "json", "cmakelists.txt": "cmake",
}

CODE_LANGS = frozenset({
    "python", "javascript", "typescript", "tsx", "vue", "svelte", "astro", "java", "kotlin", "scala", "groovy",
    "go", "rust", "php", "ruby", "erb", "csharp", "razor", "vb", "fsharp", "c", "cpp", "objc", "swift", "dart",
    "elixir", "erlang", "clojure", "lua", "perl", "r", "solidity", "vyper", "zig", "nim", "shell", "powershell",
    "batch", "sql", "prisma", "graphql", "protobuf", "html", "ejs", "handlebars", "jinja", "twig", "pug", "jsp",
    "terraform", "bicep", "dockerfile", "make", "cmake", "notebook",
})

_LANG_NAMES = {
    "javascript": "JavaScript", "typescript": "TypeScript", "tsx": "TSX", "php": "PHP", "erb": "ERB", "csharp": "C#",
    "vb": "VB.NET",
    "fsharp": "F#", "cpp": "C++", "objc": "Objective-C", "powershell": "PowerShell", "sql": "SQL", "graphql": "GraphQL",
    "protobuf": "Protocol Buffers", "html": "HTML", "ejs": "EJS", "jsp": "JSP", "make": "Makefile", "cmake": "CMake",
    "notebook": "Jupyter",
}

LOCKFILES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "uv.lock",
    "pipfile.lock", "cargo.lock", "gemfile.lock", "composer.lock", "go.sum", "packages.lock.json", "pdm.lock",
})
MANIFESTS = frozenset({
    "package.json", "pyproject.toml", "setup.py", "setup.cfg", "pipfile", "go.mod", "cargo.toml", "gemfile",
    "composer.json", "pom.xml", "build.gradle", "build.gradle.kts",
})

_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|specs?|e2e|testdata|test-data|fixtures?|__mocks__|mocks?|cypress|playwright)(/|$)"
    r"|(^|/)(test_[^/]+|conftest)\.py$|_test\.(go|py|rb|dart)$|\.(spec|test|stories|cy)\.[cm]?[jt]sx?$"
    r"|(Tests?|IT|Spec)\.(java|kt|cs|scala|groovy|swift)$|_spec\.rb$",
)
_CI_PATH = re.compile(
    r"^\.github/(workflows|actions)/.+\.ya?ml$|(^|/)action\.ya?ml$|^\.gitlab-ci\.ya?ml$|^\.gitlab/.+\.ya?ml$"
    r"|^\.circleci/|^azure-pipelines.*\.ya?ml$|^bitbucket-pipelines\.yml$|(^|/)Jenkinsfile|^\.travis\.yml$"
    r"|^\.drone\.yml$|^\.buildkite/",
    re.IGNORECASE,
)
_INFRA_PATH = re.compile(
    r"(^|/)(docker-)?compose[^/]*\.ya?ml$|(^|/)(k8s|kubernetes|helm|charts|manifests|terraform|ansible|deploy|infra)/"
    r"|(^|/)(nginx|httpd|haproxy|traefik)[^/]*\.(conf|ya?ml|toml)$|(^|/)serverless\.ya?ml$|(^|/)Caddyfile$",
    re.IGNORECASE,
)
_GENERATED = re.compile(
    r"@generated\b|Code generated by .{1,80}DO NOT EDIT|This file (?:is|was) (?:auto|automatically)[- ]?generated"
    r"|AUTO-?GENERATED(?: FILE)?\b.{0,40}(?:DO NOT|DON'T)", re.IGNORECASE,
)


@dataclass(slots=True)
class Inventory:
    """The audited file set plus an honest account of everything excluded."""

    root: Path
    files: dict[str, FileInfo] = field(default_factory=dict)
    skipped: Counter = field(default_factory=Counter)  # reason -> count
    protected: list[str] = field(default_factory=list)
    protected_tracked: list[str] = field(default_factory=list)
    is_git: bool = False
    _text: OrderedDict[str, str] = field(default_factory=OrderedDict, repr=False)
    _bytes: int = field(default=0, repr=False)

    @property
    def lines(self) -> int:
        return sum(f.lines for f in self.files.values())

    @property
    def languages(self) -> list[tuple[str, int]]:
        """Code languages by line count, largest first."""
        count: Counter = Counter()
        for info in self.files.values():
            if info.lang in CODE_LANGS and info.kind != "generated":
                count["typescript" if info.lang == "tsx" else info.lang] += info.lines
        return count.most_common()

    def text(self, path: str) -> str:
        """Share recent decoded files between planning passes, within a byte budget."""
        if path in self._text:
            self._text.move_to_end(path)
            return self._text[path]
        text = read_text(self.root / path)
        size = sys.getsizeof(text)
        if size <= TEXT_CACHE_BYTES:
            while self._bytes + size > TEXT_CACHE_BYTES:
                self._bytes -= sys.getsizeof(self._text.popitem(last=False)[1])
            self._text[path] = text
            self._bytes += size
        return text

    def forget(self) -> None:
        self._text.clear()
        self._bytes = 0

    def audited(self) -> list[FileInfo]:
        """Files an agent can be asked to read."""
        return [f for f in self.files.values() if f.kind not in ("lockfile", "generated", "data")]


def decode(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8-sig", "replace")


def read_text(path: Path) -> str:
    return decode(path.read_bytes()).replace("\r\n", "\n").replace("\r", "\n")


def language_of(path: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    if name in LANG_BY_NAME:
        return LANG_BY_NAME[name]
    if name.startswith(("dockerfile.", "containerfile.")) or name.endswith(".dockerfile"):
        return "dockerfile"
    return LANG_BY_EXT.get(os.path.splitext(name)[1], "")


def language_name(lang: str) -> str:
    """A language as people write it."""
    return _LANG_NAMES.get(lang, lang.capitalize())


def kind_of(path: str, lang: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    if name in LOCKFILES:
        return "lockfile"
    if _CI_PATH.search(path):
        return "ci"
    if _TEST_PATH.search(path):
        return "test"
    if name in MANIFESTS or re.match(r"requirements[^/]*\.(txt|in)$", name) or name.endswith((".csproj", ".fsproj")):
        return "manifest"
    if lang in ("terraform", "bicep", "dockerfile") or _INFRA_PATH.search(path):
        return "infra"
    if lang in ("markdown", "text"):
        return "docs"
    if lang in CODE_LANGS:
        return "source"
    if lang in ("css", ""):
        return "data"
    return "config"


def _walk(root: Path, include: Iterable[str] = ()) -> tuple[list[str], Counter]:
    """Every file under ``root`` without git, never following directory symlinks, and the output folders left out.

    A folder that ``include`` names is walked although its name would be skipped.
    """
    found: list[str] = []
    left: Counter = Counter()
    for base, dirs, names in os.walk(root, followlinks=False):
        rel = os.path.relpath(base, root).replace("\\", "/")
        prefix = "" if rel == "." else rel + "/"
        inside, keep = paths.is_output(prefix + "x"), []
        for name in sorted(dirs):
            low, path = name.lower(), prefix + name
            if paths.is_protected(path):
                continue
            vendored, output = low in paths.VENDORED_DIRS, not inside and paths.is_output(path + "/x")
            if (vendored or output) and not any(paths.names_folder(path, pattern) for pattern in include):
                if not vendored:
                    left[f"folder named {low}, which is usually build output"] += 1
                continue
            keep.append(name)
        dirs[:] = keep
        found.extend(prefix + n for n in names)
    return found, left


def count_lines(raw: bytes) -> int:
    """How many lines ``read_text`` gives, without decoding what need not be."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raw = decode(raw).encode("utf-8", "replace")
    breaks = raw.count(b"\n") + raw.count(b"\r") - raw.count(b"\r\n")
    return breaks + (1 if raw and not raw.endswith((b"\n", b"\r")) else 0)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:24]


def _load(root: Path, path: str, trust: bool) -> tuple[FileInfo | None, str]:
    """Read one file. Returns the record, or None and the reason it was skipped."""
    full = root / path
    name = path.rsplit("/", 1)[-1].lower()
    lang = language_of(path)
    kind = kind_of(path, lang)
    try:
        paths.follow(root, path)
        if not full.is_file():
            return None, "submodule or special file"
        size = full.stat().st_size
        if size > (MAX_LOCKFILE_BYTES if name in LOCKFILES else MAX_BYTES):
            return None, "larger than 1.5 MB"
        raw = full.read_bytes()
    except paths.PathError as exc:
        return None, str(exc)
    except (OSError, RuntimeError):  # also links that lead in a circle
        return None, "unreadable"
    if b"\0" in raw[:8192] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return None, "binary"
    lines = count_lines(raw)
    if lang in ("javascript", "css") and size > 5_000 and size / max(lines, 1) > 400:
        return None, "minified"
    if trust and kind == "source" and _GENERATED.search(raw[:2_000].decode("utf-8", "replace")):
        kind = "generated"
    return FileInfo(path=path, size=size, lines=lines, lang=lang, sha=digest(raw), kind=kind), ""


def skipped_path(path: str, include: Iterable[str], exclude: Iterable[str], only: Iterable[str], tracked: bool) -> str:
    """Selection rules shared by current and deleted files, after protected paths are removed."""
    if only and not paths.any_match(path, only):
        return "outside your selection"
    if exclude and paths.any_match(path, exclude):
        return "excluded by you"
    if not (include and paths.any_match(path, include)):
        if paths.is_vendored(path):
            return "third-party code"
        if paths.is_output(path) and not tracked:
            return "build output"
        if paths.is_skipped_name(path):
            return "minified or generated"
    return ""


def build(root: Path, include: Iterable[str] = (), exclude: Iterable[str] = (), only: Iterable[str] = (),
          trust: bool = True) -> Inventory:
    """List and classify the project's files. All three arguments are path patterns.

    ``only`` limits the inventory, ``exclude`` takes away from it, and ``include`` re-admits what is skipped by
    default, such as third-party code. Nothing re-admits protected files. Without ``trust``, a comment that calls a
    file generated does not count.
    """
    root = root.resolve()
    include, exclude, only = list(include), list(exclude), list(only)
    inventory = Inventory(root=root, is_git=git.is_repo(root))
    if inventory.is_git:
        tracked = set(git.tracked(root)) - set(git.deleted(root))
        listed = sorted(tracked | set(git.untracked(root)))
    else:
        tracked = set()
        listed, left = _walk(root, include)
        listed.sort()
        inventory.skipped.update(left)

    todo: list[str] = []
    for path in listed:
        if any("\ud800" <= c <= "\udfff" for c in path):  # no report could name it
            inventory.skipped["name is not valid UTF-8"] += 1
            continue
        if paths.is_protected(path):
            inventory.protected.append(path)
            if path in tracked:
                inventory.protected_tracked.append(path)
            continue
        if reason := skipped_path(path, include, exclude, only, path in tracked):
            inventory.skipped[reason] += 1
            continue
        todo.append(path)

    with ThreadPoolExecutor(max_workers=8) as pool:
        # Executor.map before Python 3.14 creates a future for every file up front.
        for offset in range(0, len(todo), 128):
            batch = todo[offset:offset + 128]
            for path, (info, reason) in zip(batch, pool.map(lambda p: _load(root, p, trust), batch), strict=True):
                if info is None:
                    inventory.skipped[reason] += 1
                else:
                    inventory.files[path] = info
    return inventory
