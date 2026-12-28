"""The report as an official document on A4 paper: cover, contents, numbered chapters, one fixed layout for every finding.

A browser prints it to PDF. Nothing is left out and nothing needs a click. As in the HTML report, everything that came
from an agent or from the audited code is escaped, and the page may load nothing.
"""

from __future__ import annotations

import re
from datetime import datetime
from html import escape

from spectra_audit import skills
from spectra_audit.brand import NIGHT, ORCHID, PETAL, PLUM, ROSE, WINE, emblem
from spectra_audit.core.models import SEVERITIES, Finding
from spectra_audit.core.text import clean, one_line, plural
from spectra_audit.report import markdown
from spectra_audit.report.html import ICONS, digest, rich
from spectra_audit.report.model import Report

STYLE = f"""
@page{{size:A4;margin:22mm 18mm 20mm}}
@page cover{{margin:0;
  @top-left{{content:none}}@top-right{{content:none}}@bottom-left{{content:none}}@bottom-right{{content:none}}}}
*{{box-sizing:border-box;print-color-adjust:exact;-webkit-print-color-adjust:exact}}
html{{background:#fff}}
body{{margin:0;color:{NIGHT};font:10pt/1.55 "Segoe UI","Helvetica Neue",Arial,sans-serif}}
p{{margin:0 0 2.6mm}}p,li,td,dd{{overflow-wrap:anywhere}}
a{{color:inherit;text-decoration:none}}
code,pre,.mono{{font-family:"Cascadia Code","SF Mono",Menlo,Consolas,"Liberation Mono",monospace;font-size:.88em}}
.cover{{page:cover;height:297mm;background:{NIGHT};color:{PETAL};padding:26mm 24mm 20mm;display:flex;flex-direction:column;
  break-after:page;overflow:hidden}}
.brand{{display:flex;justify-content:space-between;font-size:10pt;letter-spacing:.32em;text-transform:uppercase}}
.brand span:last-child{{letter-spacing:.08em;text-transform:none;color:{ROSE}}}
.cover .emblem{{width:92mm;height:92mm;margin:17mm auto 15mm;flex:none}}
.cover h1{{font-size:31pt;font-weight:300;line-height:1.12;letter-spacing:-.01em;margin:0 0 3mm;overflow-wrap:anywhere}}
.cover .kind{{font-size:13pt;color:{ROSE};margin:0 0 9mm}}
.cover dl{{display:grid;grid-template-columns:34mm 1fr;gap:1.7mm 4mm;margin:auto 0 0;padding-top:6mm;border-top:.3mm solid {PLUM};
  font-size:9.5pt}}
.cover dt{{color:{ROSE}}}.cover dd{{margin:0}}
section{{break-before:page}}section.on{{break-before:auto}}
h2{{font-size:20pt;font-weight:300;line-height:1.2;margin:0 0 6mm;padding-bottom:3mm;
  border-bottom:.5mm solid {ROSE};break-after:avoid}}
h2 b,h3 b{{font-weight:400;color:{ROSE};margin-right:3mm}}
h3{{font-size:12.5pt;font-weight:600;color:{PLUM};margin:8mm 0 2.6mm;break-after:avoid}}
.lead{{font-size:13pt;line-height:1.45;color:{PLUM};margin-bottom:5mm}}
.contents{{list-style:none;margin:0;padding:0}}
.contents a{{display:flex;align-items:baseline;gap:2.5mm;padding:2.1mm 0;border-bottom:.2mm solid {PETAL}}}
.contents .no{{width:9mm;color:{ROSE}}}.contents .to{{margin-left:auto;font-variant-numeric:tabular-nums}}
.contents .sub a{{padding:1.2mm 0 1.2mm 11.5mm;border:0;color:{WINE};font-size:9.5pt}}
.counts{{display:grid;grid-template-columns:repeat(5,1fr);gap:3mm;margin:0 0 6mm}}
.counts div{{border:.25mm solid {PETAL};border-top:1.2mm solid var(--c);padding:3mm 3.5mm}}
.counts b{{display:block;font-size:22pt;font-weight:300;line-height:1.1}}
.counts span{{display:flex;align-items:center;gap:1.6mm;color:{WINE};font-size:9pt}}
.critical{{--c:{NIGHT}}}.high{{--c:{PLUM}}}.medium{{--c:{ORCHID}}}.low{{--c:{ROSE}}}.info{{--c:{PETAL}}}
.i{{width:3mm;height:3mm;flex:none;fill:var(--c);color:var(--c)}}
table{{border-collapse:collapse;width:100%;font-size:8.8pt;margin:0 0 5mm}}
thead{{display:table-header-group}}tr{{break-inside:avoid}}
th{{text-align:left;font-weight:600;color:#fff;background:{PLUM};padding:1.8mm 2.2mm}}
td{{vertical-align:top;padding:1.7mm 2.2mm;border-bottom:.2mm solid {PETAL}}}
.num{{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}}
.pair th{{width:42mm;background:none;color:{WINE};border-bottom:.2mm solid {PETAL};vertical-align:top}}
.level{{display:inline-flex;align-items:center;gap:1.5mm;white-space:nowrap}}
.list td:nth-child(1){{width:13mm}}.list td:nth-child(2){{width:23mm}}.list td:nth-child(4){{width:55mm}}
.list td:nth-child(5){{width:13mm}}
.track{{height:2mm;border:.2mm solid {ROSE}}}.track svg{{display:block;width:100%;height:100%}}
.notice{{border:.4mm solid {ROSE};border-left-width:2mm;padding:3mm 4mm;margin:0 0 5mm}}
.finding{{margin:0 0 9mm;padding-top:1mm}}
.top{{break-inside:avoid;break-after:avoid}}
.bar{{display:flex;align-items:center;gap:3mm;padding:1.8mm 3mm;font-size:9pt;color:#fff;background:{NIGHT}}}
.bar .i{{fill:#fff;color:#fff}}.bar .where{{margin-left:auto;text-align:right;overflow-wrap:anywhere}}
.high .bar{{background:{PLUM}}}.medium .bar{{background:{ORCHID}}}
.low .bar,.info .bar{{background:#fff;color:{NIGHT};border:.3mm solid {ROSE}}}
.low .bar .i,.info .bar .i{{fill:{ROSE};color:{ROSE}}}
.finding h4{{font-size:12pt;font-weight:600;line-height:1.35;margin:3mm 0 2.4mm;overflow-wrap:anywhere}}
.facts{{display:grid;grid-template-columns:repeat(3,1fr);gap:1.6mm 5mm;margin:0 0 3.5mm;font-size:8.8pt}}
.facts .wide{{grid-column:span 2}}.facts dt{{color:{WINE}}}.facts dd{{margin:0}}
h5{{font-size:9pt;font-weight:600;color:{WINE};margin:3.6mm 0 1mm;break-after:avoid}}
.code{{margin:1mm 0 3mm;padding:1.6mm 0;border:.25mm solid {PETAL};border-left:1.2mm solid var(--c);
  line-height:1.5;font-size:8.4pt}}
.code div{{display:flex;break-inside:avoid}}
.code .n{{flex:none;width:12mm;padding-right:3mm;text-align:right;color:{ORCHID}}}
.code .t{{white-space:pre-wrap;overflow-wrap:anywhere;padding-right:3mm;tab-size:4}}.code .on{{font-weight:700}}
.code .on .n{{color:{NIGHT}}}
.path{{margin:0 0 3mm;padding-left:6mm}}.path li{{margin-bottom:1.6mm;break-inside:avoid}}.path .mono{{color:{WINE}}}
.fix{{border-left:1.2mm solid {ROSE};padding:.4mm 0 .4mm 4mm}}
.plain{{padding-left:5.5mm;margin:0 0 4mm}}.plain li{{margin-bottom:1.8mm}}
.end{{color:{WINE};font-size:8.8pt;border-top:.2mm solid {PETAL};padding-top:3mm;margin-top:8mm}}
"""

_MEANING = {
    "critical": "Can be used now to take over the system or its data. Fix before anything else.",
    "high": "A serious hole that needs little to be used. Fix in the current work cycle.",
    "medium": "Harmful under certain conditions, or limited in what it exposes. Plan the fix.",
    "low": "Little harm by itself, but it weakens other protection. Fix when the code is touched.",
    "info": "Worth knowing. No direct harm is expected.",
}


def _icon(severity: str) -> str:
    return f'<svg class="i" viewBox="0 0 16 16" aria-hidden="true">{ICONS[severity]}</svg>'


def _level(severity: str) -> str:
    return f'<span class="level {severity}">{_icon(severity)}{severity.capitalize()}</span>'


def _plain(text: str) -> str:
    return escape(clean(text))


def _table(head: list[str], rows: list[list[str]], kind: str = "", numbers: tuple[int, ...] = ()) -> str:
    def cells(tag: str, row: list[str]) -> str:
        return "".join(f'<{tag}{" class=num" if n in numbers else ""}>{cell}</{tag}>' for n, cell in enumerate(row))

    return (f'<table class="{kind}"><thead><tr>{cells("th", head)}</tr></thead><tbody>'
            + "".join(f"<tr>{cells('td', row)}</tr>" for row in rows)
            + "</tbody></table>")


def _pairs(rows: list[tuple[str, str]]) -> str:
    body = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows if v)
    return f'<table class="pair"><tbody>{body}</tbody></table>'


def _items(rows: list[str], tag: str = "ul") -> str:
    return f'<{tag} class="plain">' + "".join(f"<li>{row}</li>" for row in rows) + f"</{tag}>"


def _finding(report: Report, finding: Finding, names: dict[str, str], known: frozenset[str]) -> str:
    """One finding. The same parts in the same order every time; parts without content are not shown."""
    facts = [("Area", escape(names.get(finding.lens, finding.lens))), ("Status", markdown.status(finding).capitalize()),
             ("Weakness", f'<a href="https://cwe.mitre.org/data/definitions/{finding.cwe[4:]}.html">{finding.cwe}</a>'
              if re.fullmatch(r"CWE-\d+", finding.cwe) else ""),
             ("In", f"<code>{_plain(finding.symbol)}</code>" if finding.symbol else ""),
             ("CVSS", f"{finding.score:.1f} <code>{escape(finding.cvss)}</code>" if finding.cvss else "")]
    out = [f'<div class="top"><div class="bar">{_icon(finding.severity)}<strong>{escape(finding.id)}</strong>'
           f'<span>{finding.severity.capitalize()}</span><span class="where mono">{_plain(finding.location)}</span></div>'
           f"<h4>{rich(finding.title)}</h4><dl class=\"facts\">"
           + "".join(f"<div{' class=wide' if k == 'CVSS' else ''}><dt>{k}</dt><dd>{v}</dd></div>" for k, v in facts if v)
           + "</dl></div>"]
    if why := markdown.raised(finding):
        out.append(f"<p>Severity {escape(why)}. The CVSS score alone would make it medium.</p>")

    def part(title: str, body: str, kind: str = "") -> None:
        if body:
            out.append(f"<h5>{title}</h5><p{f' class={kind}' if kind else ''}>{body}</p>")

    part("Description", rich(finding.description, known))
    if finding.code.strip():
        first, last = finding.line, max(finding.end_line, finding.line)
        rows = "".join(
            f'<div{" class=on" if (number <= last if last > first else number == first) else ""}><span class="n">{number}</span>'
            f'<span class="t">{escape(row) or " "}</span></div>'
            for number, row in enumerate(clean(finding.code).rstrip("\n").split("\n"), first or 1))
        out.append(f'<h5>Evidence</h5><div class="code mono">{rows}</div>')
    if len(finding.trace) > 1:
        steps = []
        for step in finding.trace:
            line = report.source.get((step.file, step.line), "")
            spot = _plain(f"{step.file}:{step.line}")
            steps.append(f'<li>{rich(step.note) or "Passes through here"} <span class="mono">{spot}</span>'
                         + (f"<br><code>{_plain(line)}</code>" if line else "") + "</li>")
        out.append(f'<h5>Path from input to effect</h5><ol class="path">{"".join(steps)}</ol>')
    part("What happens", rich(finding.scenario, known))
    part("Impact", rich(finding.impact, known))
    part("Recommended fix", rich(finding.fix, known), "fix")
    part("Rated by the scan as", rich(finding.lead, known))
    part(markdown.opinion(finding), rich(finding.verdict, known))
    part("Also at", ", ".join(f"<code>{_plain(d)}</code>" for d in finding.duplicates))
    part("References", ", ".join(f'<a href="{escape(r)}">{escape(r.rsplit("/", 1)[-1])}</a>' for r in finding.references
                                 if re.fullmatch(r"https://osv\.dev/[\w/.-]+", r)))
    return f'<article class="finding {finding.severity}" id="{escape(finding.id)}">{"".join(out)}</article>'


def _summary(report: Report, names: dict[str, str], known: frozenset[str]) -> str:
    out = [f'<p class="lead">{escape(report.headline)}</p>']
    if not report.complete:
        out.append('<p class="notice"><strong>This audit did not finish.</strong> Results are partial. '
                   "The chapter on coverage says what is missing.</p>")
    out.append('<div class="counts">' + "".join(
        f'<div class="{s}"><b>{report.counts[s]}</b><span>{_icon(s)}{s.capitalize()}</span></div>' for s in SEVERITIES)
        + "</div>")
    if report.summary.get("overview"):
        out.append(f"<h3>Overview</h3><p>{rich(report.summary['overview'], known)}</p>")
    if report.summary.get("priorities"):
        out.append("<h3>What to do first</h3>" + _items([rich(p, known) for p in report.summary["priorities"]], "ol"))
    elif worst := [f for f in report.findings if f.severity in ("critical", "high")]:
        out.append("<h3>What to look at first</h3>" + _items(
            [f'<a href="#{escape(f.id)}">{escape(f.id)}</a> {rich(f.title)}' for f in worst[:5]], "ol"))
        if len(worst) > 5:
            out.append(f"<p>{plural(len(worst) - 5, 'more finding')} of critical or high severity follow in the overview.</p>")
    if report.summary.get("chains"):
        out.append("<h3>Findings that combine</h3>" + _items([rich(c, known) for c in report.summary["chains"]]))
    if report.findings:
        areas: dict[str, dict[str, int]] = {}
        for finding in report.findings:
            row = areas.setdefault(names.get(finding.lens, finding.lens), dict.fromkeys(SEVERITIES, 0))
            row[finding.severity] += 1
        rows = [[escape(area), *(str(n or "") for n in row.values()), str(sum(row.values()))]
                for area, row in sorted(areas.items(), key=lambda a: [-n for n in a[1].values()])]
        out.append("<h3>Findings by area</h3>" + _table(["Area", *(s.capitalize() for s in SEVERITIES), "Total"], rows,
                                                         numbers=(1, 2, 3, 4, 5, 6)))
    if report.summary.get("strengths"):
        out.append("<h3>What is sound</h3>" + _items([rich(s) for s in report.summary["strengths"]]))
    return "".join(out)


def _coverage(report: Report) -> str:
    out = []
    if report.reviewed:
        share = report.lines_read / report.lines_in_scope if report.lines_in_scope else 0
        out.append(f"<p>Agents opened {report.lines_read:,} of {report.lines_in_scope:,} lines in scope ({share:.0%}), in "
                   f"{report.files_read} of {plural(report.files_in_scope, 'file')}. This is measured from what Spectra "
                   "served to them, not from what they say they read.</p>")
        rows = [[escape(c.name), '<div class="track"><svg viewBox="0 0 100 1" preserveAspectRatio="none">'
                 f'<rect width="{c.share * 100:.0f}" height="1" fill="{ORCHID}"/></svg></div>', f"{c.share:.0%}",
                 f"{c.read:,} of {c.planned:,}", str(c.findings)] for c in report.lenses]
        out.append(_table(["Area", "Read", "", "Lines", "Findings"], rows, numbers=(2, 3, 4)))
    else:
        out.append('<p class="notice"><strong>Static scan only.</strong> No agent read the code, so logic and permission defects '
                   "were not looked for.</p>")
    if gaps := markdown.gaps(report):
        out.append("<h3>Not covered</h3>" + _items([rich(g) for g in gaps]))
    return "".join(out)


def _method(report: Report) -> str:
    levels = _table(["Severity", "Meaning"], [[_level(s), text] for s, text in _MEANING.items()])
    states = _table(["Status", "Meaning"], [
        ["Confirmed by a second reviewer", "Another session tried to refute the finding and could not."],
        ["Reported, not double-checked", "An agent read the code and reported it. Nobody has tried to refute it."],
        ["Unsettled", "A second reviewer could neither confirm nor refute it."],
        ["Static scan", "Found by a rule. No agent has reviewed it, so check it before acting."]])
    return (f"<h3>Severity</h3><p>Severities follow CVSS where a score is given.</p>{levels}<h3>Status</h3>{states}"
            f'<p class="end">{escape(markdown.footer(report))}</p>')


def render(report: Report, pages: dict[str, int] | None = None) -> str:
    """The document. ``pages`` says on which page each chapter starts, once that is known."""
    names = {i: lens.name for i, lens in skills.lenses().items()}
    ids = frozenset(f.id for f in report.findings)
    day = datetime.fromtimestamp(report.started)
    chapters: list[tuple[str, str, str]] = [("summary", "Summary", _summary(report, names, ids))]
    groups = [(s, [f for f in report.findings if f.severity == s]) for s in SEVERITIES]
    groups = [(s, found) for s, found in groups if found]
    if report.findings:
        rows = [[f'<a href="#{escape(f.id)}">{escape(f.id)}</a>', _level(f.severity), rich(f.title),
                 f"<code>{_plain(f.location)}</code>", str((pages or {}).get(f.id, ""))] for f in report.findings]
        chapters.append(("overview", "All findings at a glance",
                         _table(["No.", "Severity", "Finding", "Place", "Page"], rows, "list", (4,))))
        chapters.append(("findings", "Findings in detail", "".join(
            f'<h3 id="level-{s}"><b>{{no}}.{n}</b>{s.capitalize()} <span>({len(found)})</span></h3>'
            + "".join(_finding(report, f, names, ids) for f in found) for n, (s, found) in enumerate(groups, 1))))
    else:
        chapters.append(("findings", "Findings", "<p>Nothing was found by the checks that ran. The chapter on coverage says what "
                         "they were, because an audit cannot prove that no defects are left.</p>"))
    if report.entries:
        rows = [[(f"<code>{_plain(e.code)}</code><br>" if e.code else "") + f'<span class="mono">{_plain(e.place)}</span>',
                 rich(e.said, ids) or "Not answered", rich(", ".join(e.findings), ids)] for e in report.entries]
        chapters.append(("entries", "Entry points", "<p>Where input from outside comes in, and what the reviewing agent says "
                         "about each.</p>" + _table(["Entry point", "Who can call it and what protects it", "Findings"], rows)))
    chapters.append(("coverage", "Coverage and limits", _coverage(report)))
    for key, title, found, reason in (("dismissed", "Examined and dismissed", report.refuted, "verdict"),
                                      ("accepted", "Accepted by the project", report.suppressed, "suppressed")):
        if found:
            chapters.append((key, title, _table(["No.", "Finding", "Place", "Reason"], [
                [escape(f.id), rich(f.title), f"<code>{_plain(f.location)}</code>", rich(one_line(getattr(f, reason), 500))]
                for f in found])))
    chapters.append(("method", "How to read this report", _method(report)))

    contents, body = [], []
    for number, (key, title, text) in enumerate(chapters, 1):
        page = f'<span class="to">{(pages or {}).get(key, "")}</span>'
        contents.append(f'<li><a href="#{key}"><span class="no">{number}</span>{title}{page}</a></li>')
        if key == "findings" and groups:
            text = text.replace('<b>{no}.', f"<b>{number}.")
            contents += [f'<li class="sub"><a href="#level-{s}">{s.capitalize()} ({len(found)})'
                         f'<span class="to">{(pages or {}).get(f"level-{s}", "")}</span></a></li>' for s, found in groups]
        body.append(f'<section id="{key}"><h2><b>{number}</b>{title}</h2>{text}</section>')
    git = report.git
    made = report.agent + (f" ({report.model})" if report.model else "") if report.reviewed else "Static scan, no agent"
    control = [("Project", _plain(report.name)), ("Date", f"{day.day} {day:%B %Y, %H:%M}"),
               ("Commit", _plain(git.get("commit", "") + (f" on {git['branch']}" if git.get("branch") else "")) if git else ""),
               ("Audited by", _plain(made)), ("Second opinions", _plain(report.verifier)),
               ("Depth", report.depth.capitalize() if report.reviewed else ""),
               ("Report number", _plain(report.run_id)), ("Spectra version", _plain(report.version))]
    cover = (f'<div class="cover"><div class="brand"><span>Spectra</span><span>Confidential</span></div>{emblem(NIGHT)}'
             f'<h1>{_plain(report.name)}</h1><p class="kind">Security and reliability audit report</p><dl>'
             + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in control[1:] if v) + "</dl></div>")
    front = (f'<section class="on" id="contents"><h2>Contents</h2><ol class="contents">{"".join(contents)}</ol>'
             f"<h3>About this document</h3>{_pairs(control)}"
             "<p>This report describes weaknesses that may still be open. Share it only with people who should know them.</p>"
             "</section>")
    # The name goes into a style sheet here, where nothing but plain characters is safe.
    plain = re.sub(r"[^\w .-]+", " ", report.name, flags=re.ASCII).strip()[:60]
    edge = f"font:8pt 'Segoe UI',Arial,sans-serif;color:{WINE}"
    style = STYLE + (
        f'@page{{@top-left{{content:"{plain}";{edge}}}@top-right{{content:"Security and reliability audit report";{edge}}}'
        f'@bottom-left{{content:"Spectra  |  Confidential";{edge}}}'
        f'@bottom-right{{content:"Page " counter(page) " of " counter(pages);{edge}}}}}')
    policy = f"default-src 'none'; style-src '{digest(style)}'; base-uri 'none'; form-action 'none'"
    return (f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
            f"<title>Spectra audit report: {_plain(report.name)}</title><style>{style}</style></head>"
            f"<body>{cover}{front}{''.join(body)}</body></html>\n")
