"""The report as Markdown.

Titles, notes and code come from an agent and from the audited repository, so
everything outside code spans is escaped: no report can load an image, smuggle a
link into a pull request or notify anyone.
"""

from __future__ import annotations

import re
from datetime import datetime

from spectra_audit.core import cvss
from spectra_audit.core.git import STAGED
from spectra_audit.core.inventory import language_of
from spectra_audit.core.models import Finding, sev_rank
from spectra_audit.core.text import clean, fence, one_line, plural
from spectra_audit.report.model import Report

_SPAN = re.compile(r"(?<!`)(`+)([^`\n]+)\1(?!`)")
_SPECIAL = re.compile(r"([\\`*_\[\]<>|#~])")
_MENTION = re.compile(r"(?<![\w`])@(?=[A-Za-z0-9])")
_AUTOLINK = re.compile(r"\b(https?|ftp)://|\bwww\.", re.IGNORECASE)
_ENTITY = re.compile(r"&(?=#?\w{1,40};)")
MOST_ENTRIES = 200      # entry points listed in a report for people


def md(text: str, table: bool = False) -> str:
    """Untrusted text made inert, with inline code kept."""
    text = clean(text)
    out, at = [], 0

    def plain(part: str) -> str:
        part = _ENTITY.sub("&amp;", part)
        part = _SPECIAL.sub(r"\\\1", part)
        part = re.sub(r"(?m)^([ \t]*)([-+]|\d+[.)])(\s)", r"\1\\\2\3", part)
        part = _MENTION.sub("@\u2060", part)  # nobody gets a notification when a report is pasted into an issue
        return _AUTOLINK.sub(lambda m: m.group(0).replace("://", "&#58;//").replace("www.", "www&#46;"), part)

    for span in _SPAN.finditer(text):
        out += [plain(text[at:span.start()]), f"`{span.group(2)}`"]
        at = span.end()
    out.append(plain(text[at:]))
    joined = "".join(out)
    return joined.replace("|", "\\|").replace("\n", " ") if table else joined


def code(text: str, table: bool = False) -> str:
    """Inline code that survives backticks in the text, and in a table also its column marks."""
    text = one_line(text)
    ticks = "`" * (max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text.replace('|', chr(92) + '|') if table else text}{pad}{ticks}"


def about(report: Report) -> str:
    """One line: what was audited, how and with what."""
    git = report.git
    parts = [f"{report.depth.capitalize()} audit" if report.reviewed else "Static scan"]
    if report.agent:
        parts[0] += f" with {report.agent}" + (f" ({report.model})" if report.model else "")
    if report.verifier:
        parts.append(f"second opinions by {report.verifier}")
    if git:
        parts.append(f"commit {git.get('commit', '')}" + (f" on {git['branch']}" if git.get("branch") else ""))
    if report.diff:
        parts.append("what is about to be committed" if report.diff == STAGED else f"changes since {report.diff}")
    parts.append(datetime.fromtimestamp(report.started).strftime("%d %B %Y, %H:%M"))
    return " · ".join(parts)


def table(findings: list[Finding], limit: int = 0) -> list[str]:
    rows = ["| | Finding | Where | Status |", "|---|---|---|---|"]
    for finding in findings[:limit or None]:
        rows.append(f"| **{finding.severity}** | {md(finding.title, True)} | {code(finding.location, True)} | "
                    f"{status(finding)} |")
    if limit and len(findings) > limit:
        rows.append(f"| | and {len(findings) - limit} more | | |")
    return rows


def gate(report: Report) -> str:
    """Why the gate passes or fails, and which serious findings it left alone."""
    level = report.gate.threshold
    if count := len(report.gate.blocking):
        return f"{plural(count, 'finding')} at {level} or above"
    spared = [f for f in report.findings if sev_rank(f.severity) >= sev_rank(level)]
    if not spared:
        return f"nothing at {level} or above"
    older = sum(f.earlier for f in spared)
    unsettled = sum(f.status == "uncertain" and not f.earlier for f in spared)
    unsure = len(spared) - older - unsettled
    why = [f"{n} {what}" for n, what in ((older, "in code the change does not touch"), (unsettled, "a second reviewer could not "
           "settle"), (unsure, "with too little confidence")) if n]
    count = "does not count" if len(spared) == 1 else "do not count"
    return f"{plural(len(spared), 'finding')} at {level} or above {count}: {', '.join(why)}"


def status(finding: Finding) -> str:
    """Where a finding stands, in words a reader understands without the manual."""
    return _standing(finding) + (", in code the change does not touch" if finding.earlier else "")


def _standing(finding: Finding) -> str:
    if finding.status == "confirmed":
        return "confirmed by a second reviewer"
    if finding.status == "uncertain":
        return "unsettled"
    if finding.status == "refuted":
        return "examined and dismissed"
    if finding.source == "agent":
        return "reported, not double-checked"
    if finding.verdict:
        return "disputed, not double-checked"
    return "static scan" + ("" if finding.confidence == "high" else f", {finding.confidence} confidence")


def opinion(finding: Finding) -> str:
    """What the reviewer's words about a finding are."""
    return {"refuted": "Why it was dismissed", "open": "A first reviewer objected"}.get(finding.status, "Second opinion")


def raised(finding: Finding) -> str:
    """Why the severity is above what the score alone gives, if it is."""
    return cvss.RAISED if finding.severity == "high" and cvss.raised(finding.cwe, finding.cvss) else ""


def _finding(report: Report, finding: Finding) -> list[str]:
    why = f" ({raised(finding)})" if raised(finding) else ""
    facts = [f"**{finding.severity}**" + (f" {finding.score:.1f}{why}" if finding.cvss else ""), code(finding.location),
             finding.cwe, status(finding)]
    out = [f"### {finding.id} · {md(finding.title)}", " · ".join(f for f in facts if f)]
    if finding.description:
        out.append(md(finding.description))
    if finding.code:
        out.append(fence(clean(finding.code), language_of(finding.file)))
    if len(finding.trace) > 1:
        rows = []
        for number, step in enumerate(finding.trace, 1):
            line = report.source.get((step.file, step.line), "")
            text = f"{number}. {code(f'{step.file}:{step.line}')} {md(step.note)}"
            rows.append(text + (f"  \n   {code(line)}" if line else ""))
        out.append("**Path**\n\n" + "\n".join(rows))
    for label, value in (("What happens", finding.scenario), ("Impact", finding.impact), ("Fix", finding.fix),
                         ("Rated by the scan as", finding.lead), (opinion(finding), finding.verdict)):
        if value:
            out.append(f"**{label}.** {md(value)}")
    if finding.duplicates:
        out.append("**Also at:** " + ", ".join(code(d) for d in finding.duplicates[:12]))
    if finding.references:
        links = [f"<{r}>" for r in finding.references if re.fullmatch(r"https://osv\.dev/[\w/.-]+", r)]
        out.append(f"**References:** {', '.join(links)}")
    return out


def gaps(report: Report) -> list[str]:
    """What the audit did not look at, and why. Plain text."""
    out = [report.ended] if report.ended else []
    if report.left_out.get("units"):
        out.append(f"{report.left_out['lines']:,} lower-risk lines were left out by the limit of this depth. "
                   "A deeper run or `--max-units` covers them.")
    failed = [u for u in report.units if u.status in ("failed", "skipped", "pending", "running")]
    if failed:
        out.append(f"{plural(len(failed), 'session')} did not finish: " + "; ".join(
            f"{u.id} {u.title}" + (f" ({one_line(u.note, 160)})" if u.note else "") for u in failed[:8]) + ".")
    early = [u for u in report.units if u.status == "done" and u.note.startswith("Closed early.")]
    if early:
        out.append(f"{plural(len(early), 'session')} closed before the work was done: " + "; ".join(
            f"{u.id} {u.title} ({one_line(u.note.removeprefix('Closed early.'), 200)})" for u in early[:8]) + ".")
    if unasked := sum(u.unasked for u in report.units):
        out.append(f"{plural(unasked, 'entry point')} got no line of their own, because there were too many for one session.")
    if report.partly:
        out.append(f"{plural(len(report.partly), 'very long line')} read only in part: " + ", ".join(report.partly[:8]) + ".")
    if report.protected:
        out.append("1 credential or key file was seen but never opened." if report.protected == 1
                   else f"{report.protected} credential or key files were seen but never opened.")
    if report.skipped:
        out.append("Skipped: " + ", ".join(f"{n:,} {reason}" for reason, n in report.skipped.items()) + ".")
    return [one_line(note) for note in [*out, *report.notes]]


def entries(report: Report) -> list[str]:
    """Where input from outside comes in, and what stands behind it."""
    if not report.entries:
        return []
    rows = [
        f"| {code(e.code, True) + ' ' if e.code else ''}{code(e.place, True)} | "
        f"{md(e.said, True) or 'not answered'} | {', '.join(e.findings)} |" for e in report.entries[:MOST_ENTRIES]]
    more = len(report.entries) - MOST_ENTRIES
    return ["## Entry points\n\nWhere input from outside comes in, and what the reviewing agent says about each.",
            "\n".join(["| Entry point | Who can call it and what protects it | Findings |", "|---|---|---|", *rows])
            + (f"\n\nand {more} more in the JSON report" if more > 0 else "")]


def coverage(report: Report) -> list[str]:
    """What was read, what was not, and why."""
    out = []
    if report.reviewed:
        share = report.lines_read / report.lines_in_scope if report.lines_in_scope else 0
        out.append(f"Agents opened {report.lines_read:,} of {report.lines_in_scope:,} lines in scope ({share:.0%}), in "
                   f"{report.files_read} of {plural(report.files_in_scope, 'file')}. This is measured from what Spectra "
                   "served to them, not from what they say they read.")
        out.append("\n".join(["| Lens | Lines read | Of | Findings |", "|---|---:|---:|---:|",
                              *(f"| {md(c.name, True)} | {c.read:,} | {c.planned:,} | {c.findings} |" for c in report.lenses)]))
    else:
        out.append("Static scan only: no agent read the code, so logic and permission defects were not looked for.")
    if missing := gaps(report):
        out.append("**Not covered**\n\n" + "\n".join(f"- {md(g)}" for g in missing))
    return out


def footer(report: Report) -> str:
    """Limits of the result, and what it took."""
    text = "An audit finds defects; it cannot prove that none are left."
    sessions = sum(1 for u in report.units if u.status == "done")
    if sessions and report.usage.get("output_tokens"):
        text += (f" {plural(sessions, 'agent session')} read {report.usage.get('input_tokens', 0):,.0f} tokens "
                 f"({report.usage.get('cached_tokens', 0):,.0f} of them from cache) and wrote "
                 f"{report.usage['output_tokens']:,.0f}.")
    return f"{text} Made with Spectra {report.version}."


def render(report: Report) -> str:
    out = [f"# Spectra audit: {md(report.name)}", md(about(report)), f"## {report.headline}"]
    if not report.complete:
        out.append("> **This audit did not finish.** Results are partial; the coverage section says what is missing.")
    if report.summary.get("overview"):
        out.append(md(report.summary["overview"]))
    if report.summary.get("priorities"):
        out.append("## What to do first\n\n" + "\n".join(f"{n}. {md(p)}" for n, p in enumerate(report.summary["priorities"], 1)))
    if report.summary.get("chains"):
        out.append("## Findings that combine\n\n" + "\n".join(f"- {md(c)}" for c in report.summary["chains"]))
    if report.findings:
        out.append("\n".join(["## Findings", "", *table(report.findings)]))
        for finding in report.findings:
            out += _finding(report, finding)
    if report.summary.get("strengths"):
        out.append("## What is sound\n\n" + "\n".join(f"- {md(s)}" for s in report.summary["strengths"]))
    out += entries(report)
    out.append("## Coverage")
    out += coverage(report)
    if report.refuted:
        out.append("## Looked at and ruled out\n\n" + "\n".join(
            f"- {f.id} {md(f.title)} ({code(f.location)}): {md(one_line(f.verdict, 400))}" for f in report.refuted))
    if report.suppressed:
        out.append("## Accepted earlier\n\n" + "\n".join(
            f"- {f.id} {md(f.title)} ({code(f.location)}): {md(f.suppressed)}" for f in report.suppressed))
    out.append(f"---\n\n{footer(report)}")
    return "\n\n".join(out) + "\n"
