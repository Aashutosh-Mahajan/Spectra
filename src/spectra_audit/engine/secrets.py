"""Credentials in source files.

Known formats are matched by shape. Everything else has to look like a
credential by name *and* by value, because most ``password = "…"`` lines are
placeholders. Values are masked before they leave this module.
"""

from __future__ import annotations

import base64
import json
import re
import time
from bisect import bisect_left, insort
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from spectra_audit.core import git
from spectra_audit.core.models import Finding
from spectra_audit.core.text import Lines, entropy, mask, one_line
from spectra_audit.engine.patterns import SEVERITY_SCORE


@dataclass(frozen=True)
class Kind:
    id: str
    name: str
    pattern: re.Pattern[str]
    severity: str = "high"
    confidence: str = "high"
    hints: tuple[str, ...] = ()  # one of these must occur (lower case) before the regex runs


def _k(kind: str, name: str, pattern: str, severity: str = "high", confidence: str = "high", hint: str = "") -> Kind:
    return Kind(kind, name, re.compile(pattern), severity, confidence, tuple(hint.split()))


# Group 1 is the secret itself.
KINDS = (
    _k("private-key", "Private key",
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
       r"((?:[A-Za-z0-9+/=:.,\s\"'\\]|-(?!----)){60,}?)-----END", "critical",
       hint="private"),
    _k("aws-key", "AWS access key", r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b", hint="akia asia abia acca"),
    _k("aws-secret", "AWS secret key",
       r"(?i)aws[\w.\-]{0,20}secret[\w.\-]{0,20}[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", "critical",
       hint="aws"),
    _k("github-token", "GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b",
       "critical", hint="ghp_ gho_ ghu_ ghs_ ghr_ github_pat_"),
    _k("gitlab-token", "GitLab token", r"\b(gl(?:pat|dt|rt|cbt|ptt)-[A-Za-z0-9_\-]{20,})", "critical",
       hint="glpat- gldt- glrt- glcbt- glptt-"),
    _k("slack-token", "Slack token", r"\b(xox[abposr]-[A-Za-z0-9-]{20,})", hint="xox"),
    _k("slack-webhook", "Slack webhook", r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})",
       "medium", hint="hooks.slack.com"),
    _k("discord-webhook", "Discord webhook",
       r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]{60,})", "medium",
       hint="/api/webhooks/"),
    _k("stripe-key", "Stripe live key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})", "critical", hint="k_live_"),
    _k("anthropic-key", "Anthropic API key", r"\b(sk-ant-[a-z]+\d\d-[A-Za-z0-9_\-]{80,})", hint="sk-ant-"),
    _k("openai-key", "OpenAI API key",
       r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})",
       hint="sk-"),
    _k("huggingface-token", "Hugging Face token", r"\b(hf_[A-Za-z0-9]{34,})\b", hint="hf_"),
    _k("groq-key", "Groq API key", r"\b(gsk_[A-Za-z0-9]{48,})\b", hint="gsk_"),
    _k("xai-key", "xAI API key", r"\b(xai-[A-Za-z0-9]{70,})\b", hint="xai-"),
    _k("google-key", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})(?![\w-])", "medium", "medium", hint="aiza"),
    _k("google-oauth", "Google OAuth client secret", r"\b(GOCSPX-[A-Za-z0-9_\-]{28})", hint="gocspx-"),
    _k("sendgrid-key", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})", hint="sg."),
    _k("twilio-key", "Twilio credential", r"(?i)twilio[^\n]{0,60}[\"'=:\s]((?:SK)?[0-9a-f]{32})\b", "high", "medium",
       hint="twilio"),
    _k("mailgun-key", "Mailgun API key", r"\b(key-[0-9a-f]{32})\b", hint="key-"),
    _k("npm-token", "npm token", r"\b(npm_[A-Za-z0-9]{36})\b", "critical", hint="npm_"),
    _k("pypi-token", "PyPI token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})", "critical", hint="pypi-"),
    _k("shopify-token", "Shopify token", r"\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b",
       hint="shpat_ shpca_ shppa_ shpss_"),
    _k("digitalocean-token", "DigitalOcean token", r"\b(do[opr]_v1_[0-9a-f]{64})\b", "critical", hint="_v1_"),
    _k("databricks-token", "Databricks token", r"\b(dapi[0-9a-f]{32})\b", hint="dapi"),
    _k("azure-storage-key", "Azure storage key", r"AccountKey=([A-Za-z0-9+/]{86}==)", "critical", hint="accountkey="),
    _k("linear-key", "Linear API key", r"\b(lin_api_[A-Za-z0-9]{40})\b", hint="lin_api_"),
    _k("supabase-secret", "Supabase secret key", r"\b(sbp_[0-9a-f]{40}|sb_secret_[A-Za-z0-9_\-]{20,})", "critical",
       hint="sbp_ sb_secret_"),
    _k("telegram-token", "Telegram bot token", r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})(?![\w-])", hint=":aa"),
    _k("jwt", "Signed token", r"(?<![\w\-])(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})", "medium",
       "medium", hint="eyj"),
    _k("database-url", "Database password in a connection string",
       r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|clickhouse)(?:\+\w+)?://"
       r"[^\s:/@'\"`]*:([^\s@'\"`/]{3,})@[^\s'\"`]+", hint="://"),
    _k("url-password", "Password in a URL", r"\bhttps?://[^/\s:@'\"`<>{}$]+:([^/\s:@'\"`<>{}$]{6,})@[\w.-]+", "medium",
       "medium", hint="http"),
)

GENERIC = re.compile(
    r"(?i)(?<![\w.\-])[\"']?([\w.\-]{0,80}(?:secret|passwd|password|passphrase|token|api[_\-]?key|access[_\-]?key|auth[_\-]?key|"
    r"private[_\-]?key|encryption[_\-]?key|signing[_\-]?key|credentials?)[\w\-]{0,60})[\"']?\]?\s*(?::=|=>|[:=])\s*"
    r"(?:[a-z]*\(\s*)?[\"'`]([^\"'`\s]{8,200})[\"'`]"
)
_NOT_A_VALUE_NAME = re.compile(
    r"(?i)(?:name|_?id|url|uri|path|file|field|header|type|param|label|regex|pattern|length|prefix|suffix|column|"
    r"placeholder|hint|message|error|title|text|selector|class|endpoint|route|scope|expiry|expires\w*|ttl|format|"
    r"policy|strength|reset|input|attr|attribute|test_?id|public_?key|publishable\w*|limit|count|usage|budget|max)$"
)
# What such a name says is no credential, unless it goes on: `tokenizer_model` is a setting, `TOKENIZER_API_KEY` is a key.
_PUBLIC_NAME = re.compile(
    r"(?i)public_?key_?token(?:_?value)?|tokeni[sz](?:ers?|ing|ation)?|hashers?|algorithms?|existing_?secret[\w.\-]*|"
    r"token_?(?:address|program|model|algorithm|type|mint|contract|encoding)(?:e?s)?"
    r"(?-i:(?<=[a-z])(?![a-z])|(?<=[A-Z])(?![A-Za-z]))|(?:(?:^|[_.\-])version|(?-i:[a-z0-9]Version))s?$"
)
_KEY_WORD = re.compile(r"(?i)key|secret|token|pass(?:word|wd|phrase)|credential")
_PUBLIC_VALUE = re.compile(r"arn:|projects/|0x[0-9a-fA-F]{40}$|(?:HS|RS|ES|PS)(?:256|384|512)(?:\b|-)")
_PLACEHOLDER = re.compile(
    r"(?i)^(?:[x*.\-_#0]{3,}|<.*|\$.*|\{.*|%.*|\[.*|@.*|your\w*[-_ ]?.*|my[-_ ].*|change[-_ ]?(?:me|this|it).*|"
    r"replace.*|insert.*|enter.*|todo.*|dummy.*|fake.*|mock.*|sample.*|placeholder.*|some[-_].*|none|null|undefined|"
    r"true|false|password\W?\d{0,4}|passw0rd|secret\W?\d{0,4}|admin\W?\d{0,4}|root|user(?:name)?|postgres|mysql|redis|"
    r"guest|foo.*|bar.*|baz.*|qwerty.*|1234.*|abc123.*|abcdef.*|not[-_ ]?(?:a|real|set|used).*|redacted.*|"
    r"test(?:ing)?[-_]?.*|dev(?:elopment)?[-_]?.*|local.*|insecure.*|default.*|https?://.*|/.*|\.{1,2}/.*)$"
)
_LOCAL_HOST = re.compile(
    r"@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal|db|database|postgres|mysql|mariadb|mongo|"
    r"mongodb|redis|rabbitmq|[\w.-]*example\.(?:com|org|net)|host|hostname|server|HOST)(?:[:/?\s\"'`]|$)"
)


def _is_public(name: str) -> bool:
    ends = [match.end() for match in _PUBLIC_NAME.finditer(name)]
    return bool(ends) and not _KEY_WORD.search(name, ends[-1])


def _is_placeholder(value: str) -> bool:
    if _PLACEHOLDER.match(value) or re.search(r"(?i)example|placeholder|changeme|your[-_]|xxxx|\.\.\.|\$\{|\{\{", value):
        return True
    return len(set(value)) <= 3


def _looks_generated(value: str) -> bool:
    """A value a person or generator made up, as opposed to a word, key name or path."""
    if re.fullmatch(r"[A-Za-z]+(?:[-_.: ][A-Za-z]+)*", value) and entropy(value) < 4.2:
        return False
    if re.fullmatch(r"[A-Z]+(?:_[A-Z]+)*_?\*", value):  # a pattern for names of environment variables
        return False
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    if not (has_digit and has_alpha) and not re.search(r"[!@#$%^&*]", value):
        return False
    if re.fullmatch(r"[\w./-]+\.(?:js|ts|py|json|ya?ml|png|svg|html|css|txt|pem)(?:#.*)?", value):
        return False
    return entropy(value) >= (3.0 if len(value) >= 16 else 2.5)


def _claims(token: str) -> dict:
    """The readable part of a JWT."""
    try:
        body = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (ValueError, IndexError, RecursionError):
        return {}


@dataclass(frozen=True)
class Hit:
    kind: str
    name: str
    value: str
    start: int
    end: int
    severity: str
    confidence: str
    note: str = ""


def find(text: str, generic: bool = True) -> Iterator[Hit]:
    """Every credential in ``text``, best explanation first, without overlaps."""
    taken: list[tuple[int, int]] = []  # sorted, and never overlapping

    def free(start: int, end: int) -> bool:
        at = bisect_left(taken, (start, end))
        return (at == 0 or taken[at - 1][1] <= start) and (at == len(taken) or taken[at][0] >= end)

    lowered = text.lower()
    for kind in KINDS:
        if not any(hint in lowered for hint in kind.hints):
            continue
        for match in kind.pattern.finditer(text):
            value, (start, end) = match.group(1), match.span(1)
            if not free(start, end) or _is_placeholder(value.strip()):
                continue
            severity, confidence, note = kind.severity, kind.confidence, ""
            if kind.id == "jwt":
                claims = _claims(value)
                role = claims.get("role")
                if role == "anon":
                    continue  # Supabase's public key: meant to be shipped
                if role == "service_role":
                    severity, confidence = "critical", "high"
                    note = "It is a Supabase service_role key, which skips row-level security."
                elif isinstance(claims.get("exp"), (int, float)) and claims["exp"] < time.time():
                    severity, confidence, note = "low", "medium", "The token has expired."
            elif kind.id == "database-url":
                if _LOCAL_HOST.search(match.group(0)[match.group(0).rfind("@"):]):
                    severity, confidence = "low", "low"
            elif kind.id == "google-key" and re.search(r"(?i)firebase|authDomain", text[max(0, start - 300): end + 300]):
                severity, confidence, note = "low", "low", "Firebase web keys are public by design; restrict the key by referrer."
            insort(taken, (start, end))
            yield Hit(kind.id, kind.name, value, start, end, severity, confidence, note)
    if not generic:
        return
    for match in GENERIC.finditer(text):
        name, value = match.group(1), match.group(2)
        start, end = match.span(2)
        if not free(start, end) or _NOT_A_VALUE_NAME.search(name) or _is_public(name) \
                or _PUBLIC_VALUE.match(value) or _is_placeholder(value) \
                or not _looks_generated(value) or value.lower() == name.lower():
            continue
        insort(taken, (start, end))
        strong = len(value) >= 20 and entropy(value) >= 3.5
        yield Hit("hardcoded", f"Hard-coded credential in {name.strip('.-')[:40]}", value, start, end, "high",
                  "high" if strong else "medium")


def redact(text: str) -> str:
    """``text`` with every credential masked. Used on everything shown to people or agents."""
    out, at = [], 0
    for hit in sorted(find(text), key=lambda h: h.start):
        hidden = mask(hit.value)
        if hit.kind == "private-key":
            hidden = " [private key hidden by Spectra]" + "\n" * hit.value.count("\n")  # line numbers must not move
        out += [text[at:hit.start], hidden]
        at = hit.end
    return "".join([*out, text[at:]])


FIX = (
    "Revoke the credential now; deleting the line does not remove it from git history. "
    "Then load the new one from the environment or a secret manager."
)


def scan(path: str, text: str, kind: str) -> list[Finding]:
    """Findings for one file, one per distinct value."""
    found: dict[str, Finding] = {}
    lines, places = [], Lines(text)
    for hit in find(text, generic=kind not in ("docs", "lockfile")):
        line = places.at(hit.start)
        if hit.value in found:
            found[hit.value].duplicates.append(f"{path}:{line}")
            continue
        severity, confidence = hit.severity, hit.confidence
        if kind in ("test", "docs"):
            severity, confidence = "low", "low"
        if not lines:
            lines = redact(text).split("\n")
        source = lines[line - 1] if line <= len(lines) else ""
        found[hit.value] = Finding(
            title=hit.name if hit.kind == "hardcoded" else f"{hit.name} in the source",
            severity=severity, score=SEVERITY_SCORE[severity], file=path, line=line, lens="crypto-secrets", cwe="CWE-798",
            rule=f"secret-{hit.kind}", confidence=confidence, code=source[:400],
            description=("Anyone who can read the code can use this credential. " + hit.note).strip(), fix=FIX,
        )
    return list(found.values())


MOST_OF_A_LINE = 20_000     # bytes of a line in the history that are searched


_HUNK = re.compile(rb"@@+ ((?:-\d+(?:,\d+)? )+)\+(\d+)(?:,(\d+))? @@")  # several old ranges in a merge


def scan_history(root: Path, known: set[str], budget: float = 60, limit: int = 200) -> tuple[list[Finding], str]:
    """Credentials that were committed once and are no longer in the working tree.

    Returns the findings, and why the search ended early if it did.
    """
    from spectra_audit.core.paths import is_protected

    found: dict[str, Finding] = {}
    commit = path = ""
    line = new = 0
    old: list[int] = []  # what is left of a hunk in each parent of the commit
    # Without attributes: `*.json -diff` would hide what was in those files.
    output = git.rows(root, "log", "--all", "-p", "-U0", "--no-ext-diff", "--no-textconv", "--no-color", "--format=%x00%h",
                      "--cc", "--no-renames", "--diff-filter=AM", "--src-prefix=a/", "--dst-prefix=b/", timeout=budget,
                      attributes=False)
    try:
        for raw in output:
            if raw.startswith(b"\0"):
                commit, new, old = raw[1:].decode("ascii", "replace").strip(), 0, []
            elif (new or any(old)) and not (sign := raw[:len(old)]).strip(b"+- "):
                # Lines are counted, because those of a file may look like the lines around them. In a merge they have one
                # sign for each parent, and only what none of these had is new.
                gone = b"-" in sign
                old = [left - (mark == (b"-" if gone else b" ")[0]) for left, mark in zip(old, sign, strict=False)]
                if gone:
                    continue
                line, new = line + 1, new - 1
                if b" " in sign or is_protected(path):
                    continue
                text = raw[len(sign):][:MOST_OF_A_LINE].decode("utf-8", "replace").rstrip("\n")
                for hit in find(text, generic=False):
                    if hit.value in known or hit.value in found or hit.confidence == "low":
                        continue
                    if len(found) >= limit:
                        return list(found.values()), f"It has more than {limit} credentials."
                    found[hit.value] = Finding(
                        title=f"{hit.name} in git history", severity=hit.severity, score=SEVERITY_SCORE[hit.severity],
                        file=path, line=line, lens="crypto-secrets", cwe="CWE-798", rule=f"secret-{hit.kind}",
                        confidence="medium", code=redact(text)[:400], symbol=f"commit {commit}",
                        description=f"It was added in commit {commit} and is still readable there, although the file no "
                                    "longer contains it.", fix=FIX,
                    )
            elif raw.startswith(b"diff --"):
                path, new, old = "", 0, []
            elif not path and raw.startswith(b"+++ "):
                path = git.name_in(raw)
            elif hunk := _HUNK.match(raw):
                old = [int(count or 1) for count in re.findall(rb"-\d+(?:,(\d+))?", hunk[1])]
                line, new = int(hunk[2]) - 1, int(hunk[3] or 1)
    except git.GitError as exc:
        return list(found.values()), one_line(str(exc), 300)
    finally:
        output.close()
    return list(found.values()), ""
