"""Path policy: which files Spectra may open, and which it never opens.

Everything that turns a caller-supplied path into a file on disk goes through
:func:`resolve_inside`, so an agent (or a hostile repository) cannot make
Spectra read outside the project or follow a symlink out of it.
"""

from __future__ import annotations

import fnmatch
import os
import re
from functools import lru_cache
from pathlib import Path, PurePosixPath


class PathError(ValueError):
    """The path is not one Spectra may read."""


# Files that hold credentials, keys or tool state. They are never opened: not
# scanned, not quoted, not sent to an agent. If one is tracked by git, that is
# reported from its name alone.
PROTECTED = (
    # Environment files
    ".env", ".env.*", "*.env", "*.env.*", ".env*", ".envrc", ".envfile",
    "env.json", "env.yaml", "env.yml",
    # Secret and credential files
    "secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml", "secrets.ini", "secrets.xml",
    "secret.json", "secret.yaml", "secret.yml", "secret.toml", "secret.ini", "secret.xml",
    "credentials.json", "credentials.yaml", "credentials.yml", "credentials.toml",
    "credentials.ini", "credentials.xml", "credential.json", "credential.yaml", "credential.yml",
    "*credentials*.json", "*credentials*.yaml", "*credentials*.yml",
    "*service_account*.json", "*service-account*.json", "*serviceaccount*.json",
    "*firebase-adminsdk*.json", "google-services.json", "googleservice-info.plist",
    "client_secret*.json", "client_secrets*.json", "oauth-credentials.json",
    "local.settings.json", "appsettings.*.json", "master.key", "credentials.yml.enc", "auth.json",
    ".netrc", "_netrc", ".htpasswd", ".npmrc", ".pypirc", ".git-credentials",
    "*.tfvars", "*.tfvars.json", "*.tfstate*", ".vault-token", "*.kdbx", "*.ovpn",
    # Keys, certificates and keystores
    "*.pem", "*.key", "*.pkcs12", "*.pfx", "*.p12", "*.crt", "*.cer", "*.der",
    "*.keystore", "*.jks", "*.truststore", "*.ppk",
    "id_rsa", "id_rsa.*", "*.id_rsa", "*.id_rsa.*",
    "id_ecdsa", "id_ecdsa.*", "*.id_ecdsa", "*.id_ecdsa.*",
    "id_ed25519", "id_ed25519.*", "*.id_ed25519", "*.id_ed25519.*",
    "id_dsa", "id_dsa.*", "*.id_dsa", "*.id_dsa.*",
    # Shell and database history
    ".*_history", ".history", "*.history",
    # Tool and cloud state
    ".spectra", ".aws", "aws_credentials", "aws_config", ".kube", "kubeconfig", ".kubeconfig",
    "*kubeconfig*", ".docker", ".dockercfg", ".ssh", ".gnupg", ".secrets",
)

# Directories that never hold first-party source.
VENDORED_DIRS = frozenset({
    "node_modules", "bower_components", "jspm_packages", ".venv", "venv", "virtualenv", "site-packages",
    "__pycache__", ".git", ".svn", ".hg", ".tox", ".nox", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".next", ".nuxt", ".turbo", ".svelte-kit", ".parcel-cache", ".angular", ".gradle", ".terraform",
    ".nyc_output", ".idea", ".vscode", ".vs", "pods", ".eggs", ".bundle", ".dart_tool", ".serverless",
    "vendor", "third_party", "third-party",
})

# Directories that are usually build output. They are skipped unless git tracks
# their files, because some projects keep real source in e.g. ``build/``.
OUTPUT_DIRS = frozenset({"dist", "build", "out", "target", "env", "coverage", "bin", "obj"})

SKIP_FILES = (
    "*.min.js", "*.min.css", "*.bundle.js", "*.map", ".ds_store", "thumbs.db", "*.snap",
)


def _compile(patterns: tuple[str, ...]) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{fnmatch.translate(p)})" for p in patterns))


_PROTECTED_RE = _compile(PROTECTED)
_SKIP_RE = _compile(SKIP_FILES)


@lru_cache(maxsize=65536)
def _protected_part(part: str) -> bool:
    return _PROTECTED_RE.match(part) is not None


def norm(path: str) -> str:
    """Repo-relative POSIX form of ``path``."""
    text = path.replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text.strip("/")


def is_protected(path: str) -> bool:
    """True when any component of ``path`` names a credential, key or tool-state file."""
    return any(_protected_part(part) for part in norm(path).lower().split("/") if part)


def is_vendored(path: str) -> bool:
    parts = norm(path).lower().split("/")
    return any(part in VENDORED_DIRS for part in parts[:-1]) or parts[-1] in VENDORED_DIRS


def is_output(path: str) -> bool:
    parts = norm(path).lower().split("/")[:-1]
    cache = ("storage", "framework") in zip(parts, parts[1:], strict=False)  # Laravel's compiled pages
    return cache or any(part in OUTPUT_DIRS for part in parts)


def is_skipped_name(path: str) -> bool:
    return _SKIP_RE.match(norm(path).lower().rsplit("/", 1)[-1]) is not None


@lru_cache(maxsize=4096)
def _glob_re(pattern: str) -> re.Pattern[str]:
    """Compile a gitignore-flavoured glob: ``**`` crosses directories, ``*`` does not."""
    pattern = norm(pattern)
    out: list[str] = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif char == "*":
            out.append("[^/]*")
            i += 1
        elif char == "?":
            out.append("[^/]")
            i += 1
        elif char == "{" and "}" in pattern[i:]:
            end = pattern.index("}", i)
            out.append("(?:" + "|".join(re.escape(p) for p in pattern[i + 1:end].split(",")) + ")")
            i = end + 1
        else:
            out.append(re.escape(char))
            i += 1
    return re.compile("".join(out) + r"(?:/.*)?\Z", re.IGNORECASE)


def glob_match(path: str, pattern: str) -> bool:
    """Match ``path`` against ``pattern``. A pattern without ``/`` matches at any depth."""
    pattern = norm(pattern)
    if not pattern:
        return False
    if "/" not in pattern:
        pattern = "**/" + pattern
    return _glob_re(pattern).match(norm(path)) is not None


def names_folder(folder: str, pattern: str) -> bool:
    """True when ``pattern`` itself names this folder, as ``**/build/*.py`` names every ``build``. A bare wildcard does
    not, or ``**/*.py`` would open every folder of third-party code."""
    pattern = norm(pattern)
    parts = (pattern if "/" in pattern else "**/" + pattern).split("/")
    folder, parent = norm(folder), norm(folder).rpartition("/")[0]
    for end, part in enumerate(parts, 1):
        if part.strip("*?"):
            found = _glob_re("/".join(parts[:end]))
            if found.match(folder) and not (parent and found.match(parent)):
                return True
    return False


def any_match(path: str, patterns: list[str] | tuple[str, ...]) -> bool:
    return any(glob_match(path, p) for p in patterns)


def follow(root: Path, path: str) -> str:
    """Where a listed file really is, relative to ``root``. Raises :class:`PathError` when a link leads somewhere else
    than into the project, or to a protected file."""
    try:
        real = Path(os.path.realpath(root / path)).relative_to(root).as_posix()
    except (ValueError, OSError):
        raise PathError("links outside the project") from None
    if is_protected(real):
        raise PathError("links to a protected file")
    if is_vendored(real) and not is_vendored(path):  # such as `.git`, where build servers leave credentials
        raise PathError("links to files that are not audited")
    return real


def resolve_inside(root: Path, path: str) -> Path:
    """Resolve ``path`` under ``root`` or raise :class:`PathError`.

    Rejects absolute paths elsewhere, ``..`` escapes, symlinks that leave the
    root, and protected files.
    """
    raw = path.strip().strip('"').strip("'")
    if not raw or "\x00" in raw:
        raise PathError("Empty or invalid path.")
    root = root.resolve()
    candidate = Path(raw)
    full = candidate if candidate.is_absolute() else root / norm(raw)
    try:
        resolved = Path(os.path.realpath(full))
        relative = resolved.relative_to(root)
    except (ValueError, OSError):
        raise PathError(f"{path!r} is outside the audited project.") from None
    shown = PurePosixPath(relative.as_posix())
    if is_protected(str(shown)) or is_protected(raw if not candidate.is_absolute() else str(shown)):
        raise PathError(f"{shown} is a protected file (credentials, keys or tool state). Spectra never opens it.")
    return resolved


def is_home(folder: Path) -> bool:
    """Whether this is a home folder, a drive, or a folder above one: never a project to walk through."""
    real, home = folder.resolve(), Path.home().resolve()
    return real == Path(real.anchor) or real == home or real in home.parents
