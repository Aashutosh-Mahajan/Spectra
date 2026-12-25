"""Settings, from least to most specific: defaults, your machine, the project, the command line.

Two files are read:

``~/.spectra/config.toml``
    Yours. May define custom agents, because those run commands.
``spectra.toml`` in the project
    Part of the repository, so it is treated as untrusted: it can tune an audit
    but can never name a command to run.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from difflib import get_close_matches
from pathlib import Path
from typing import Any

from spectra_audit.core.models import SEVERITIES

PROJECT_FILE = "spectra.toml"
DEPTHS = ("quick", "standard", "deep")


class ConfigError(ValueError):
    """A settings file has a value Spectra cannot use."""


@dataclass(slots=True)
class Config:
    agent: str = ""
    model: str = ""
    effort: str = ""
    depth: str = "standard"
    jobs: int = 3
    lenses: list[str] = field(default_factory=list)
    only: list[str] = field(default_factory=list)     # limits the audit to these paths
    include: list[str] = field(default_factory=list)  # adds paths that are skipped by default
    exclude: list[str] = field(default_factory=list)
    verify_with: str = ""
    max_units: int = 0
    session_timeout: int = 900
    offline: bool = False
    fail_on: str = "high"
    min_confidence: str = "medium"
    disabled_rules: list[str] = field(default_factory=list)
    rule_severity: dict[str, str] = field(default_factory=dict)
    trust: bool = True       # whether the project's own settings, baseline and ignore comments count
    custom_agents: dict[str, dict[str, Any]] = field(default_factory=dict)
    notices: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


def user_dir() -> Path:
    return Path(os.environ.get("SPECTRA_HOME") or Path.home() / ".spectra")


_FIELDS: dict[str, dict[str, tuple[str, type]]] = {
    "audit": {
        "agent": ("agent", str), "model": ("model", str), "effort": ("effort", str), "depth": ("depth", str),
        "jobs": ("jobs", int), "lenses": ("lenses", list),
        "only": ("only", list), "include": ("include", list), "exclude": ("exclude", list),
        "verify_with": ("verify_with", str), "max_units": ("max_units", int),
        "session_timeout": ("session_timeout", int), "offline": ("offline", bool),
    },
    "ci": {"fail_on": ("fail_on", str), "min_confidence": ("min_confidence", str)},
    "rules": {"disable": ("disabled_rules", list), "severity": ("rule_severity", dict)},
}


_KINDS = {str: "text", int: "a whole number", bool: "true or false", list: "a list", dict: "a table"}


def _read(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text("utf-8-sig"))
    except FileNotFoundError:
        return {}
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path} is not valid TOML: {exc}") from None
    except RecursionError:
        raise ConfigError(f"{path} is nested too deeply.") from None
    except OSError as exc:  # a folder of that name, or no permission
        raise ConfigError(f"{path} cannot be read: {exc.strerror or exc}.") from None


def _apply(config: Config, data: dict[str, Any], origin: Path) -> None:
    for section, body in data.items():
        if section == "agents":
            continue
        known = _FIELDS.get(section)
        if known is None or not isinstance(body, dict):
            home = next((name for name, keys in _FIELDS.items() if section in keys), "")
            config.notices.append(f"{origin.name}: {section} belongs under [{home}], so it is ignored." if home else
                                  f"{origin.name}: unknown section [{section}] ignored.")
            continue
        for key, value in body.items():
            if key not in known:
                near = get_close_matches(key, known, 1)
                config.notices.append(f"{origin.name}: unknown setting {section}.{key} ignored."
                                      + (f" Did you mean {near[0]}?" if near else ""))
                continue
            attr, kind = known[key]
            if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
                raise ConfigError(f"{origin}: {section}.{key} must be {_KINDS[kind]}.")
            if kind is list and not all(isinstance(item, str) for item in value):
                raise ConfigError(f"{origin}: {section}.{key} must be a list of texts.")
            setattr(config, attr, value)


def validate(config: Config) -> Config:
    if config.depth not in DEPTHS:
        raise ConfigError(f"depth must be one of {', '.join(DEPTHS)}; got {config.depth!r}.")
    if config.fail_on not in (*SEVERITIES, "never"):
        raise ConfigError(f"fail_on must be one of {', '.join(SEVERITIES)} or never; got {config.fail_on!r}.")
    if config.min_confidence not in ("high", "medium", "low"):
        raise ConfigError(f"min_confidence must be high, medium or low; got {config.min_confidence!r}.")
    for rule, severity in config.rule_severity.items():
        if severity not in SEVERITIES:
            raise ConfigError(f"rules.severity.{rule} must be one of {', '.join(SEVERITIES)}.")
    for name in ("agent", "model", "effort", "verify_with"):  # these become arguments of another program
        if not re.fullmatch(r"(?:[A-Za-z0-9][\w./:@+\[\]-]{0,150})?", getattr(config, name)):
            raise ConfigError(f"{name} has characters that no agent or model name has: {getattr(config, name)!r}.")
    config.jobs = max(1, min(config.jobs, 16))
    config.session_timeout = max(60, config.session_timeout)
    return config


def load(root: Path, trust: bool = True) -> Config:
    """The settings for a project. Without ``trust`` nothing the project says about its own audit is followed."""
    config = Config(trust=trust)
    user_file = user_dir() / "config.toml"
    if data := _read(user_file):
        _apply(config, data, user_file)
        config.custom_agents = {k: v for k, v in data.get("agents", {}).items() if isinstance(v, dict)}
        config.sources.append(str(user_file))
    project_file = root / PROJECT_FILE
    if trust and (data := _read(project_file)):
        if "agents" in data:
            config.notices.append(
                f"{PROJECT_FILE}: [agents] ignored. Custom agents run commands, so they are only read from {user_file}."
            )
        _apply(config, data, project_file)
        config.sources.append(PROJECT_FILE)
    return validate(config)


TEMPLATE = """\
# Spectra settings for this project. Every value is optional.
# Docs: https://github.com/Aashutosh-Mahajan/Spectra#configuration

[audit]
depth = "standard"        # quick, standard or deep
jobs = 3                  # agent sessions that run at the same time
# lenses = ["injection", "access"]   # default: every lens that fits this codebase
exclude = []              # paths to leave out, e.g. ["docs/**", "examples/**"]
# only = ["services/api/**"]         # audit nothing but these paths
# include = ["vendor/ours/**"]       # also these, although they are skipped by default as third-party or generated

[ci]
fail_on = "high"          # critical, high, medium, low, info or never
min_confidence = "medium" # findings below this never fail the build

[rules]
disable = []              # rule ids from `spectra rules`

# [rules.severity]
# "docker-unpinned-base" = "info"
"""
