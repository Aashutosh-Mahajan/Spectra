"""What a build server needs: the base to compare with, annotations, a summary and outputs."""

from __future__ import annotations

import json
import os
import secrets
import sys
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from fnmatch import fnmatch
from pathlib import Path
from typing import TYPE_CHECKING

from spectra_audit.cli.look import Look
from spectra_audit.core.text import one_line, plural
from spectra_audit.report.markdown import about, gaps, gate, md, table
from spectra_audit.report.model import Report

if TYPE_CHECKING:
    from spectra_audit.agents.base import Agent

MOST_NOTES = 10             # GitHub shows ten annotations of a kind per step
_NOTED = ("critical", "high", "medium")
SUMMARY_LIMIT = 900_000     # GitHub refuses a summary above 1 MiB


def base_ref() -> str:
    """The commit or branch a change request goes into, or an empty string for an ordinary build."""
    if commit := os.environ.get("CI_MERGE_REQUEST_DIFF_BASE_SHA"):  # GitLab
        return commit
    # GitHub, Bitbucket, Azure and Jenkins name the branch. Its state on the server counts, not a local copy.
    for name in ("GITHUB_BASE_REF", "BITBUCKET_PR_DESTINATION_BRANCH", "SYSTEM_PULLREQUEST_TARGETBRANCH", "CHANGE_TARGET"):
        if branch := os.environ.get(name, "").removeprefix("refs/heads/"):
            return f"origin/{branch}"
    return ""


def on_github() -> bool:
    return os.environ.get("GITHUB_ACTIONS") == "true"


def without_secrets(agent: Agent) -> str:
    """Why GitHub gives this build no secrets, when the agent needs one. An empty string means it can sign in."""
    if any(value and fnmatch(name, pattern) for name, value in os.environ.items() for pattern in agent.secrets):
        return ""
    if os.environ.get("GITHUB_ACTOR") == "dependabot[bot]":
        return "Dependabot started this build"
    try:
        change = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text("utf-8"))["pull_request"]
        own = change["base"]["repo"]["full_name"]
        return "" if (change["head"].get("repo") or {}).get("full_name") == own else "This pull request comes from a fork"
    except (KeyError, TypeError, AttributeError, OSError, ValueError):
        return ""


@contextmanager
def plain_output(look: Look) -> Iterator[None]:
    """Stop GitHub from reading commands in what is printed, since file names and code come from the change under review."""
    if not on_github():
        yield
        return
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}", file=look.console.file, flush=True)
    try:
        yield
    finally:
        sys.stdout.flush()
        print(f"\n::{token}::", file=look.console.file, flush=True)


def _value(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _property(text: str) -> str:
    return _value(text).replace(":", "%3A").replace(",", "%2C")


def annotations(report: Report) -> list[str]:
    """Workflow commands that mark findings on the changed lines. What fails the build comes first."""
    blocking, folder = {f.id for f in report.gate.blocking}, report.git.get("prefix", "")
    lines = []
    for level, items in (("error", [f for f in report.findings if f.id in blocking]),
                         ("warning", [f for f in report.findings if f.id not in blocking and f.severity in _NOTED])):
        for item in items[:MOST_NOTES]:
            where = f"file={_property(folder + item.file)}"
            if item.line:
                where += f",line={item.line},endLine={max(item.end_line, item.line)}"
            text = one_line(" ".join(filter(None, (item.impact or item.description, item.fix and f"Fix: {item.fix}"))), 900)
            title = _property(f"Spectra: {one_line(item.title, 150)}")
            lines.append(f"::{level} {where},title={title}::{_value(text or item.title)}")
    return lines


def summary(report: Report) -> str:
    """The result as Markdown for the page of a build."""
    out = ["## Spectra", md(about(report)), f"**{report.headline}**"]
    if report.gate.threshold != "never":
        out.append(f"The gate {'passes' if report.gate.passed else 'fails'}: {gate(report)}.")
    if report.findings:
        out.append("\n".join(table(report.findings, 50)))
    if report.suppressed:
        out.append(f"{plural(len(report.suppressed), 'finding')} accepted by the baseline or an ignore comment.")
    if missing := gaps(report):
        out.append("**Not covered**\n\n" + "\n".join(f"- {md(gap)}" for gap in missing))
    text = "\n\n".join(out) + "\n"
    return text if len(text.encode()) < SUMMARY_LIMIT else text.encode()[:SUMMARY_LIMIT].decode("utf-8", "ignore")


def _append(variable: str, text: str) -> None:
    if path := os.environ.get(variable):
        with open(path, "a", encoding="utf-8", newline="\n") as file:
            file.write(text)


def publish(look: Look, report: Report, files: Iterable[Path]) -> None:
    """Tell GitHub about the result: annotations, the job page and step outputs."""
    if not on_github():
        return
    for line in annotations(report):
        print(line, file=look.console.file, flush=True)
    _append("GITHUB_STEP_SUMMARY", summary(report))
    outputs = {"findings": str(sum(report.counts.values())), "blocking": str(len(report.gate.blocking)),
               **{path.suffix.lstrip(".").lower(): str(path) for path in files}}
    _append("GITHUB_OUTPUT", "".join(f"{name}={one_line(value)}\n" for name, value in outputs.items()))
