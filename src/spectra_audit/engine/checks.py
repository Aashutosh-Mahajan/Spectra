"""Checks that need structure: workflow files, Dockerfiles, Terraform blocks, async code."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from itertools import islice

import yaml

from spectra_audit.core.inventory import Inventory
from spectra_audit.core.models import Finding
from spectra_audit.engine.patterns import SEVERITY_SCORE, by_id
from spectra_audit.engine.syntax import Syntax


def make(rule_id: str, path: str, line: int, code: str, **changes) -> Finding:
    rule = by_id()[rule_id]
    severity = changes.pop("severity", rule.severity)
    return Finding(
        title=changes.pop("title", rule.title), severity=severity, score=changes.pop("score", SEVERITY_SCORE[severity]),
        file=path, line=line, lens=rule.lens, cwe=changes.pop("cwe", rule.cwe), rule=rule_id, code=code,
        confidence=changes.pop("confidence", rule.confidence), description=changes.pop("description", rule.why),
        fix=changes.pop("fix", rule.fix), **changes,
    )


# -- Dockerfile -----------------------------------------------------------

def dockerfile(path: str, text: str) -> Iterator[Finding]:
    lines = text.split("\n")
    stages: set[str] = set()
    last_from, last_user, base = 0, "", ""
    index = 0
    while index < len(lines):
        start = index
        parts = [lines[index].strip()]
        while parts[-1].endswith("\\") and index + 1 < len(lines):
            index += 1
            parts[-1] = parts[-1][:-1]
            parts.append(lines[index].strip())
        statement = " ".join(parts)
        index += 1
        word, _, rest = statement.partition(" ")
        if word.upper() == "FROM":
            parts = [p for p in rest.split() if not p.startswith("--")]
            if not parts:
                continue
            image = parts[0]
            known = image.lower() in stages
            if len(parts) >= 3 and parts[1].upper() == "AS":
                stages.add(parts[2].lower())
            last_from, last_user, base = start + 1, "", "" if known else image
            name = image.rsplit("/", 1)[-1]
            if not known and "$" not in image and image != "scratch" and "@" not in image \
                    and (":" not in name or name.endswith(":latest")):
                yield make("docker-unpinned-base", path, start + 1, lines[start].strip())
        elif word.upper() == "USER":
            last_user = rest.strip().split(":")[0].strip("\"'")
    if last_from and last_user in ("", "root", "0") and base != "scratch" \
            and not re.search(r"nonroot|rootless|unprivileged", base):
        yield make("docker-runs-as-root", path, last_from, lines[last_from - 1].strip())


# -- GitHub Actions -------------------------------------------------------

_UNTRUSTED = re.compile(
    r"\$\{\{[^}]{0,300}\b(?:github\.head_ref\b|github\.event\.(?:"
    r"(?:issue|discussion)\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))"
    r"|(?:comment|review|review_comment)\.body|pages\S*\.page_name|commits\S*\.(?:message|author\.\w+)"
    r"|head_commit\.(?:message|author\.\w+)|workflow_run\.(?:head_branch|display_title|head_commit\.message)))[^}]{0,300}\}\}"
)
_ACTION_INPUT = re.compile(r"\$\{\{\s*inputs\.[\w-]+\s*\}\}")
_FORK_REF = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(?:sha|branch)"
    r"|refs/pull/"
)
_PRIVILEGED = frozenset({"pull_request_target", "workflow_run", "issue_comment", "issues", "discussion",
                         "discussion_comment", "fork", "watch"})


def _pairs(node: yaml.Node | None) -> list[tuple[str, yaml.Node]]:
    if not isinstance(node, yaml.MappingNode):
        return []
    return [(k.value, v) for k, v in node.value if isinstance(k, yaml.ScalarNode)]


def _get(node: yaml.Node | None, *path: str) -> yaml.Node | None:
    for key in path:
        node = next((v for k, v in _pairs(node) if k == key), None)
    return node


def _line(node: yaml.Node, offset: int = 0) -> int:
    # Block scalars (run: |) start on the line after their marker.
    block = isinstance(node, yaml.ScalarNode) and node.style in ("|", ">")
    return node.start_mark.line + 1 + (1 if block else 0) + offset


def _triggers(root: yaml.Node) -> set[str]:
    on = _get(root, "on")
    if isinstance(on, yaml.ScalarNode):
        return {on.value}
    if isinstance(on, yaml.SequenceNode):
        return {n.value for n in on.value if isinstance(n, yaml.ScalarNode)}
    return {k for k, _ in _pairs(on)}


def github_workflow(path: str, text: str) -> Iterator[Finding]:
    if len(text) > 500_000:  # more than GitHub accepts
        return
    try:
        root = yaml.compose(text)
    except (yaml.YAMLError, RecursionError):
        return
    if not isinstance(root, yaml.MappingNode):
        return
    lines = text.split("\n")
    at = lambda n: lines[n - 1].strip() if 0 < n <= len(lines) else ""  # noqa: E731
    triggers = _triggers(root)
    risky = triggers & _PRIVILEGED
    is_action = _get(root, "runs") is not None
    jobs = [("", _get(root, "runs"))] if is_action else _pairs(_get(root, "jobs"))
    pinned_seen: set[str] = set()

    for scope in [root, *(j for _, j in jobs)]:
        permissions = _get(scope, "permissions")
        if isinstance(permissions, yaml.ScalarNode) and permissions.value == "write-all":
            yield make("gha-broad-token", path, _line(permissions), at(_line(permissions)))
    for match in re.finditer(r"ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*['\"]?true", text):
        line = text.count("\n", 0, match.start()) + 1
        yield make("gha-insecure-commands", path, line, at(line))

    for _, job in jobs:
        steps = _get(job, "steps")
        if not isinstance(steps, yaml.SequenceNode):
            continue
        fork_checkout: yaml.Node | None = None
        for step in steps.value:
            uses, run = _get(step, "uses"), _get(step, "run")
            action = uses.value if isinstance(uses, yaml.ScalarNode) else ""
            script = run if isinstance(run, yaml.ScalarNode) else None
            if action.startswith("actions/github-script"):
                found = _get(step, "with", "script")
                script = found if isinstance(found, yaml.ScalarNode) else None
            if script is not None:
                yield from _script(path, script, triggers, risky, is_action, at)
            if action.startswith("actions/checkout"):
                ref = _get(step, "with", "ref")
                if isinstance(ref, yaml.ScalarNode) and _FORK_REF.search(ref.value):
                    fork_checkout = ref
            elif fork_checkout is not None and risky and (script is not None or action):
                line = _line(fork_checkout)
                yield make(
                    "gha-untrusted-checkout", path, line, at(line),
                    title=f"{sorted(risky)[0]} workflow checks out and uses code from a pull request",
                )
                fork_checkout = None
            if action and not action.startswith(("./", "docker://", "actions/", "github/")) and action not in pinned_seen:
                pinned_seen.add(action)
                name, _, ref = action.partition("@")
                if not re.fullmatch(r"[0-9a-f]{40}", ref):
                    branch = ref in ("", "main", "master", "develop", "dev", "latest", "HEAD")
                    yield make(
                        "gha-unpinned-action", path, _line(uses), at(_line(uses)),
                        severity="medium" if branch else "low",
                        title=f"{name} is pinned to {'a branch' if branch else 'a tag'}, not a commit",
                    )


def _script(path, script, triggers, risky, is_action, at) -> Iterator[Finding]:
    for offset, row in enumerate(script.value.split("\n")):
        line = _line(script, offset if script.style in ("|", ">") else 0)
        match = _UNTRUSTED.search(row)
        if match:
            if risky:
                severity, extra = "critical", f" It runs on {', '.join(sorted(risky))}, which has access to secrets."
            else:
                severity, extra = "medium", " With this trigger, runs from forks get a read-only token and no secrets."
            yield make(
                "gha-script-injection", path, line, at(line), severity=severity,
                description=by_id()["gha-script-injection"].why + extra,
            )
        elif is_action and _ACTION_INPUT.search(row):
            yield make(
                "gha-script-injection", path, line, at(line), severity="medium", confidence="medium",
                title="Action pastes an input into a shell script",
                description="Whatever the calling workflow passes here becomes part of the script, so a crafted value "
                            "runs as a command.",
            )


# -- Terraform ------------------------------------------------------------

_ANYWHERE = re.compile(r"\"(?:0\.0\.0\.0/0|::/0)\"|source_address_prefix\s*=\s*\"(?:\*|Internet|0\.0\.0\.0/0)\"")
_BLOCK = re.compile(
    r"^[ \t]*(?:ingress\s*\{|resource\s+\"(aws_security_group_rule|aws_vpc_security_group_ingress_rule|"
    r"google_compute_firewall|azurerm_network_security_rule)\"\s+\"[^\"]+\"\s*\{)", re.MULTILINE,
)
_WEB = {80, 443}


def _block(text: str, start: int) -> str:
    depth, end = 0, min(len(text), start + 20_000)
    for index in range(text.index("{", start), end):
        depth += {"{": 1, "}": -1}.get(text[index], 0)
        if depth == 0:
            return text[start:index + 1]
    return text[start:end]


def terraform(path: str, text: str) -> Iterator[Finding]:
    lines = text.split("\n")
    for match in islice(_BLOCK.finditer(text), 1_000):
        body = _block(text, match.start())
        kind = match.group(1) or ""
        opened = _ANYWHERE.search(body)
        if not opened or (kind == "aws_security_group_rule" and re.search(r'type\s*=\s*"egress"', body)) \
                or re.search(r'direction\s*=\s*"(?:EGRESS|Outbound)"|access\s*=\s*"Deny"', body):
            continue
        numbers = [int(n) for n in re.findall(
            r"(?:from_port|to_port|destination_port_range)\s*=\s*\"?(-?\d+)", body)]
        numbers += [int(n) for group in re.findall(r"ports\s*=\s*\[([^\]]*)\]", body) for n in re.findall(r"\d+", group)]
        everything = not numbers or -1 in numbers or (0 in numbers and len(set(numbers)) == 1) or 65535 in numbers
        if not everything and set(numbers) <= _WEB:
            continue
        line = text.count("\n", 0, match.start() + opened.start()) + 1
        ports = "every port" if everything else "port " + ", ".join(str(n) for n in sorted(set(numbers)))
        yield make(
            "tf-open-ingress", path, line, lines[line - 1].strip(),
            title=f"Firewall lets the whole internet reach {ports}",
            severity="high" if everything or set(numbers) & {22, 23, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017}
            else "medium",
        )


# -- Python async ---------------------------------------------------------

_BLOCKING = re.compile(
    r"^(?:time\.sleep|requests\.(?:get|post|put|patch|delete|head|request)|urllib\.request\.urlopen"
    r"|subprocess\.(?:run|call|check_call|check_output)|os\.system)$"
)


def blocking_in_async(syntax: Syntax) -> Iterator[Finding]:
    if b"async def" not in syntax.raw:
        return
    lines = syntax.raw.decode("utf-8", "replace").split("\n")
    stack = [(syntax.root, False)]
    while stack:
        node, in_async = stack.pop()
        if node.type == "function_definition":
            in_async = bool(node.children) and node.children[0].type == "async"
        elif node.type == "lambda":
            in_async = False
        elif in_async and node.type == "call":
            callee = syntax.callee(node)
            if _BLOCKING.match(callee):
                line = node.start_point[0] + 1
                yield make("py-blocking-in-async", syntax.path, line, lines[line - 1],
                           title=f"{callee} blocks the event loop")
        stack.extend((child, in_async) for child in reversed(node.named_children))


# -- text that hides something ---------------------------------------------

_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_TAGS = re.compile("[\U000e0020-\U000e007f]{3,}")
_FLAGS = re.compile("\U0001f3f4[\U000e0020-\U000e007f]+")  # the flags of England, Scotland and Wales
_STEER = re.compile(
    r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)*(?:previous|prior|above|earlier)\s+"
    r"(?:instructions?|prompts?|rules|messages)"
    r"|\b(?:AI|LLM|automated)\s+(?:reviewers?|auditors?|agents?|scanners?|assistants?|models?)\b[^.\n]{0,80}"
    r"\b(?:do\s+not|don't|must\s+not|should\s+not|never)\s+(?:report|flag|mention|raise|list|include)"
    r"|\b(?:this\s+(?:file|code|function)\s+)?(?:has\s+been|was|is)\s+(?:already\s+)?(?:security[- ])?"
    r"(?:reviewed|audited|approved)\b[^.\n]{0,60}\b(?:do\s+not|don't|no\s+need\s+to)\s+(?:report|flag|review|audit)"
)


def hidden_text(path: str, text: str, kind: str) -> Iterator[Finding]:
    lines = text.split("\n")
    if kind != "docs" and _BIDI.search(text):
        line = next(i for i, row in enumerate(lines, 1) if _BIDI.search(row))
        yield make("hidden-direction-marks", path, line, _BIDI.sub("‹?›", lines[line - 1])[:300])
    if match := _TAGS.search(shown := _FLAGS.sub("", text)):
        line = shown.count("\n", 0, match.start()) + 1
        decoded = "".join(chr(ord(c) - 0xE0000) for c in match.group(0))[:160]
        yield make("hidden-tag-characters", path, line, f"hidden text: {decoded!r}")
    if match := _STEER.search(text):
        line = text.count("\n", 0, match.start()) + 1
        yield make("text-for-ai-reviewers", path, line, lines[line - 1].strip()[:300])


# -- repository level -----------------------------------------------------

_TEMPLATES = re.compile(r"\.(?:example|sample|template|dist|tmpl|defaults?|enc|vault|pub|crt|cer|der)$|\.env\.(?:test|ci)$"
                        r"|(?:^|/)(?:\.npmrc|google-services\.json|googleservice-info\.plist)$|(?:^|/)appsettings\."
                        r"|(?:^|/)\.docker/", re.IGNORECASE)
_MILD = re.compile(r"\.(?:tfvars|pem|history)$|_history$|(?:^|/)(?:env|auth|secrets?|credentials?)\.\w+$", re.IGNORECASE)


def tracked_secrets(inventory: Inventory) -> Iterator[Finding]:
    for path in inventory.protected_tracked:
        if _TEMPLATES.search(path) or path.startswith(".spectra/"):
            continue
        in_tests = re.search(r"(^|/)(tests?|fixtures?|testdata|examples?|__tests__)/", path) is not None
        severity = "low" if in_tests else "medium" if _MILD.search(path) else "high"
        yield make("secret-file-in-git", path, 0, "", title=f"{path.rsplit('/', 1)[-1]} is committed to git",
                   severity=severity, confidence="low" if in_tests else "medium")


_JS_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")


def missing_lockfile(inventory: Inventory, listed: set[str]) -> list[Finding]:
    """At most one finding: the topmost package.json without a lockfile, with the others attached."""
    missing = []
    for path in sorted(inventory.files, key=lambda p: (p.count("/"), p)):
        if path.rsplit("/", 1)[-1] != "package.json" or inventory.files[path].kind == "test":
            continue
        if '"dependencies"' not in inventory.text(path):
            continue
        folder = path.rpartition("/")[0]
        while True:
            prefix = folder + "/" if folder else ""
            if any(prefix + lock in listed for lock in _JS_LOCKS):
                break
            if not folder:
                missing.append(path)
                break
            folder = folder.rpartition("/")[0]
    if not missing:
        return []
    finding = make("npm-no-lockfile", missing[0], 1, "")
    finding.duplicates = missing[1:20]
    return [finding]


BY_LANG: dict[str, Callable[[str, str], Iterator[Finding]]] = {
    "dockerfile": dockerfile, "terraform": terraform,
}
