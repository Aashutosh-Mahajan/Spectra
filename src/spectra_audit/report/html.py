"""The report as one HTML file.

It needs no network and no server. Everything that came from an agent or from
the audited code is escaped, and the content policy only admits the one script
and the one style sheet whose hashes are in the page.
"""

from __future__ import annotations

import base64
import hashlib
import re
from html import escape

from spectra_audit import skills
from spectra_audit.core.models import SEVERITIES, Finding
from spectra_audit.core.text import clean, one_line, plural
from spectra_audit.report import markdown
from spectra_audit.report.model import Report

_ICONS = {
    "critical": '<path d="M5.2 1h5.6L15 5.2v5.6L10.8 15H5.2L1 10.8V5.2z"/>',
    "high": '<path d="M8 1.2 15.4 14.4H.6z"/>',
    "medium": '<path d="M8 .8 15.2 8 8 15.2.8 8z"/>',
    "low": '<circle cx="8" cy="8" r="6.2"/>',
    "info": '<circle cx="8" cy="8" r="5.2" fill="none" stroke="currentColor" stroke-width="2.4"/>',
}

STYLE = """
:root{color-scheme:light dark;--page:#f6f7f9;--card:#fff;--ink:#15181c;--soft:#59616d;--line:#e1e5ea;--sunk:#f2f4f7;
--accent:#257de0;--link:#1b64be;--track:#dde6f1;--hit:#fdf0dc;--critical:#dc3c3d;--high:#f18a59;--medium:#fbb315;--low:#7b8ea8;
  --info:#8a94a3;
--sans:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:ui-monospace,"Cascadia Code","SF Mono",Menlo,Consolas,"Liberation Mono",monospace}
@media (prefers-color-scheme:dark){:root{--page:#0f1114;--card:#171a1e;--ink:#e8ebef;--soft:#a2aab6;--line:#2a2f36;--sunk:#111417;
--accent:#338ced;--link:#6aabf1;--track:#26323f;--hit:#33291a;--low:#8fa3be;--info:#8a94a3}}
*{box-sizing:border-box}
html{scroll-padding-top:5rem;-webkit-text-size-adjust:100%}
body{margin:0;background:var(--page);color:var(--ink);font:16px/1.6 var(--sans)}
.band{height:4px;display:flex}.band i{flex:1}
main,header,footer{max-width:62rem;margin:0 auto;padding:0 1.5rem}
header{padding-top:2.5rem}
.mark{display:flex;align-items:center;gap:.6rem;font-size:.9rem;color:var(--soft)}
.mark svg{width:1.35rem;height:1.35rem;flex:none}
h1{font-size:1.15rem;font-weight:600;margin:1.6rem 0 .2rem;overflow-wrap:anywhere}
.headline{font-size:clamp(1.7rem,4.2vw,2.5rem);line-height:1.15;letter-spacing:-.022em;font-weight:650;margin:0;text-wrap:balance}
.about{color:var(--soft);font-size:.9rem;margin:.8rem 0 0}
h2{font-size:1.3rem;letter-spacing:-.01em;margin:3.2rem 0 .8rem}
h3{font-size:1rem;margin:1.8rem 0 .5rem}
p{margin:.7rem 0}p,li{max-width:70ch;overflow-wrap:anywhere}
a{color:var(--link)}
code{font:.875em var(--mono);background:var(--sunk);border:1px solid var(--line);border-radius:4px;padding:.05em .3em;
  overflow-wrap:anywhere}
.notice{border:1px solid var(--line);border-left:4px solid var(--medium);background:var(--card);border-radius:6px;
  padding:.8rem 1rem;margin:1.4rem 0}
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:.6rem;margin:1.8rem 0 0;padding:0}
.tile{font:inherit;color:inherit;text-align:left;background:var(--card);border:1px solid var(--line);border-radius:8px;
  padding:.75rem .9rem;cursor:pointer}
.tile b{display:block;font-size:1.9rem;line-height:1.15;font-weight:600;font-variant-numeric:tabular-nums}
.tile span{display:flex;align-items:center;gap:.4rem;font-size:.88rem;color:var(--soft)}
.tile:disabled{cursor:default}.tile:disabled b{color:var(--soft)}
.tile:not(:disabled):hover{border-color:var(--soft)}
.tile[aria-pressed=true]{border-color:var(--accent);box-shadow:inset 0 0 0 1px var(--accent)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.i{width:.8rem;height:.8rem;flex:none;fill:currentColor}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
.tools{position:sticky;top:0;z-index:2;display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;background:var(--page);
  padding:.8rem 0;border-bottom:1px solid var(--line)}
.tools input,.tools select,.tools button{font:inherit;font-size:.92rem;color:var(--ink);background:var(--card);
  border:1px solid var(--line);border-radius:6px;padding:.4rem .6rem;min-height:2.3rem}
.tools input{flex:1 1 12rem;min-width:0}.tools button{cursor:pointer}
.shown{color:var(--soft);font-size:.88rem;margin-left:auto;font-variant-numeric:tabular-nums}
.finding{border-bottom:1px solid var(--line)}
.finding>summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:1rem 3.2rem 1fr auto;gap:0 .8rem;
  align-items:baseline;padding:.85rem .3rem}
.finding>summary::-webkit-details-marker{display:none}
.finding>summary:hover{background:var(--card)}
.finding>summary .i{align-self:center;width:.95rem;height:.95rem}
.id{font:.82rem var(--mono);color:var(--soft)}
.title{font-weight:560;overflow-wrap:anywhere}
.where{grid-column:3;font:.82rem var(--mono);color:var(--soft);overflow-wrap:anywhere}
.level{font-size:.88rem;color:var(--soft);white-space:nowrap}
.body{padding:.2rem .3rem 2rem 6.1rem}
.facts{display:flex;flex-wrap:wrap;gap:.2rem 1.4rem;font-size:.88rem;color:var(--soft);margin:0 0 .8rem}
.code{font:.84rem/1.6 var(--mono);background:var(--card);border:1px solid var(--line);border-radius:6px;overflow-x:auto;
  margin:1rem 0;padding:.5rem 0;tab-size:4}
.code div{display:flex;min-width:max-content;padding-right:1rem}
.code .n{flex:none;width:4rem;padding-right:1rem;text-align:right;color:var(--soft);user-select:none}
.code .on{background:var(--hit)}.code span{white-space:pre}
.path{list-style:none;margin:1rem 0;padding:0}
.path li{position:relative;padding:0 0 1rem 1.7rem;max-width:none}
.path li::before{content:"";position:absolute;left:.28rem;top:.45rem;width:.7rem;height:.7rem;border-radius:50%;
  background:var(--page);border:2px solid var(--accent)}
.path li::after{content:"";position:absolute;left:.58rem;top:1.25rem;bottom:-.4rem;width:2px;background:var(--track)}
.path li:last-child::after{display:none}.path li:last-child::before{background:var(--accent)}.path li:last-child{padding-bottom:0}
.path pre{margin:.25rem 0 0;font:.84rem/1.5 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere;color:var(--ink)}
.path small{font:.82rem var(--mono);color:var(--soft)}
dl{margin:1rem 0 0}dt{font-weight:600;margin-top:.9rem}dd{margin:.1rem 0 0;max-width:70ch;overflow-wrap:anywhere}
.empty{color:var(--soft);padding:1.5rem .3rem}
table{border-collapse:collapse;width:100%;font-size:.93rem}
.scroll{overflow-x:auto}
th{text-align:left;font-weight:500;color:var(--soft);font-size:.86rem}
th,td{padding:.45rem .8rem .45rem 0;border-bottom:1px solid var(--line)}
.entries td{vertical-align:top;overflow-wrap:anywhere}.entries td:first-child{width:38%}.entries code{font-size:.84rem}
.entries small{display:block;font:.82rem var(--mono);color:var(--soft)}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.bar{width:38%}.bar div{height:8px;border-radius:4px;background:var(--track)}
.bar i{display:block;height:8px;border-radius:4px;background:var(--accent)}
footer{color:var(--soft);font-size:.88rem;padding-top:3rem;padding-bottom:3rem}
@media (max-width:640px){.tiles{grid-template-columns:repeat(auto-fit,minmax(5.6rem,1fr))}.tile b{font-size:1.5rem}
.finding>summary{grid-template-columns:1rem 1fr auto}.id{display:none}.where{grid-column:2}.body{padding-left:.3rem}
  .bar{width:26%}.shown{margin-left:0}.tools{position:static}html{scroll-padding-top:0}
.entries thead{display:none}.entries tr{display:grid;grid-template-columns:1fr auto;gap:.3rem .8rem;padding:.8rem 0;
  border-bottom:1px solid var(--line)}
.entries td,.entries td:first-child{border:0;padding:0;width:auto}.entries td:nth-child(2){grid-area:2/1/3/3}}
@media print{:root{--page:#fff;--card:#fff;--ink:#000;--soft:#444;--line:#ccc;--sunk:#f4f4f4;--track:#dde6f1;--hit:#fdf0dc;
  --accent:#257de0;--link:#1b64be}
body{font-size:10.5pt}*{print-color-adjust:exact;-webkit-print-color-adjust:exact}.tools,.hint{display:none}
  main,header,footer{max-width:none;padding:0}
.body{padding-left:0}.code div{min-width:0}.code span{white-space:pre-wrap;overflow-wrap:anywhere}
  .code,.path li,.tile,tr{break-inside:avoid}h2,h3,summary{break-after:avoid}}
@page{size:A4;margin:16mm 14mm}
"""

SCRIPT = """
(()=>{const all=(s,e=document)=>[...e.querySelectorAll(s)],one=s=>document.querySelector(s);
const cards=all('.finding'),tiles=all('.tile'),lens=one('#lens'),state=one('#state'),words=one('#words');
if(!cards.length)return;
const text=new Map(cards.map(c=>[c,c.textContent.toLowerCase()]));
function apply(){const on=tiles.filter(t=>t.getAttribute('aria-pressed')==='true').map(t=>t.value);
const terms=words.value.toLowerCase().split(/\\s+/).filter(Boolean);let n=0;
for(const c of cards){const ok=(!on.length||on.includes(c.dataset.severity))&&(!lens.value||c.dataset.lens===lens.value)
&&(!state.value||c.dataset.state===state.value)&&terms.every(t=>text.get(c).includes(t));c.hidden=!ok;if(ok)n++}
one('#shown').textContent=n===cards.length?`${n} shown`:`${n} of ${cards.length} shown`;one('#none').hidden=n>0}
for(const t of tiles)t.addEventListener('click',()=>{
t.setAttribute('aria-pressed',t.getAttribute('aria-pressed')!=='true');apply()});
lens.addEventListener('change',apply);state.addEventListener('change',apply);words.addEventListener('input',apply);
const every=one('#every');every.addEventListener('click',()=>{const open=cards.some(c=>!c.hidden&&!c.open);
for(const c of cards)if(!c.hidden)c.open=open;every.textContent=open?'Close all':'Open all'});
function jump(){const c=document.getElementById(decodeURIComponent(location.hash.slice(1)));
if(c&&c.classList.contains('finding')){c.hidden=false;c.open=true;c.scrollIntoView()}}
addEventListener('hashchange',jump);jump();
addEventListener('beforeprint',()=>{for(const c of cards)c.open=true})})();
"""


def _hash(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def _icon(severity: str) -> str:
    return f'<svg class="i {severity}" viewBox="0 0 16 16" aria-hidden="true">{_ICONS[severity]}</svg>'


def rich(text: str, known: frozenset[str] = frozenset()) -> str:
    """Escaped text with inline code kept and ids of known findings linked."""
    out, at = [], 0
    text = clean(text)

    def link(part: str) -> str:
        safe = escape(part)
        return re.sub(r"\b[FS]\d+\b", lambda m: f'<a href="#{m.group(0)}">{m.group(0)}</a>' if m.group(0) in known
                      else m.group(0), safe)

    for span in re.finditer(r"(?<!`)(`+)([^`\n]+)\1(?!`)", text):
        out += [link(text[at:span.start()]), f"<code>{escape(span.group(2).strip())}</code>"]
        at = span.end()
    out.append(link(text[at:]))
    return "".join(out).replace("\n", "<br>")


def _code(finding: Finding) -> str:
    first, last = finding.line, max(finding.end_line, finding.line)
    rows = []
    for number, row in enumerate(clean(finding.code).rstrip("\n").split("\n"), first or 1):
        marked = ' class="on"' if last > first and number <= last or number == first else ""
        rows.append(f'<div{marked}><span class="n">{number}</span><span>{escape(row) or " "}</span></div>')
    return f'<div class="code" tabindex="0" role="region" aria-label="Code at {escape(finding.location)}">{"".join(rows)}</div>'


def _path(report: Report, finding: Finding) -> str:
    rows = []
    for step in finding.trace:
        line = report.source.get((step.file, step.line), "")
        rows.append(f"<li>{rich(step.note) or 'Passes through here'} <small>{escape(clean(f'{step.file}:{step.line}'))}</small>"
                    + (f"<pre>{escape(clean(line))}</pre>" if line else "") + "</li>")
    return f'<ol class="path" aria-label="Path from input to effect">{"".join(rows)}</ol>'


def _finding(report: Report, finding: Finding, names: dict[str, str], known: frozenset[str], expanded: bool) -> str:
    state = finding.status if finding.source == "agent" or finding.status != "open" else "static"
    facts = [escape(names.get(finding.lens, finding.lens)), markdown.status(finding).capitalize()]
    if match := re.fullmatch(r"CWE-(\d+)", finding.cwe):
        facts.insert(1, f'<a href="https://cwe.mitre.org/data/definitions/{match.group(1)}.html" rel="noreferrer">'
                     f"{finding.cwe}</a>")
    if finding.symbol:
        facts.append(f"in <code>{escape(clean(finding.symbol))}</code>")
    if finding.cvss:
        facts.append(f"<code>{escape(finding.cvss)}</code>")
    body = [f'<p class="facts">{"".join(f"<span>{f}</span>" for f in facts)}</p>']
    if finding.description:
        body.append(f"<p>{rich(finding.description, known)}</p>")
    if finding.code.strip():
        body.append(_code(finding))
    if len(finding.trace) > 1:
        body.append(_path(report, finding))
    parts = [("What happens", finding.scenario), ("Impact", finding.impact), ("Fix", finding.fix),
             ("Rated by the scan as", finding.lead), (markdown.opinion(finding), finding.verdict)]
    if any(value for _, value in parts):
        body.append("<dl>" + "".join(f"<dt>{k}</dt><dd>{rich(v, known)}</dd>" for k, v in parts if v) + "</dl>")
    if finding.duplicates:
        most = len(finding.duplicates) if expanded else 12
        places = ", ".join(f"<code>{escape(clean(d))}</code>" for d in finding.duplicates[:most])
        more = len(finding.duplicates) - most
        body.append(f"<p>Also at {places}{f' and {more} more places' if more > 0 else ''}.</p>")
    links = [r for r in finding.references if re.fullmatch(r"https://osv\.dev/[\w/.-]+", r)]
    if links:
        body.append("<p>" + ", ".join(f'<a href="{escape(r)}" rel="noreferrer">{escape(r.rsplit("/", 1)[-1])}</a>'
                                      for r in links[:12]) + "</p>")
    score = f" {finding.score:.1f}" if finding.cvss else ""
    why = markdown.raised(finding)
    title = f' title="{escape(why)}"' if why else ""
    if why:
        body.insert(0, f"<p>Severity {escape(why)}. The CVSS score alone would make it medium.</p>")
    return (
        f'<details class="finding" id="{escape(finding.id)}" data-severity="{finding.severity}" '
        f'data-lens="{escape(finding.lens)}" data-state="{state}"{" open" if expanded else ""}>'
        f'<summary>{_icon(finding.severity)}<span class="id">{escape(finding.id)}</span>'
        f'<span class="title">{rich(finding.title)}</span>'
        f'<span class="level"{title}>{finding.severity.capitalize()}{score}</span>'
        f'<span class="where">{escape(clean(finding.location))}</span></summary>'
        f'<div class="body">{"".join(body)}</div></details>'
    )


def _tools(report: Report, names: dict[str, str]) -> str:
    lenses = sorted({f.lens for f in report.findings}, key=lambda x: names.get(x, x))
    states = [("confirmed", "Confirmed"), ("open", "Not double-checked"), ("uncertain", "Unsettled"), ("static", "Static scan")]
    present = {f.status if f.source == "agent" or f.status != "open" else "static" for f in report.findings}
    return (
        '<div class="tools"><input id="words" type="search" placeholder="Search findings" aria-label="Search findings">'
        '<select id="lens" aria-label="Lens"><option value="">All lenses</option>'
        + "".join(f'<option value="{escape(i)}">{escape(names.get(i, i))}</option>' for i in lenses)
        + '</select><select id="state" aria-label="Status"><option value="">Any status</option>'
        + "".join(f'<option value="{k}">{v}</option>' for k, v in states if k in present)
        + f'</select><button type="button" id="every">Open all</button><span class="shown" id="shown" aria-live="polite">'
        f"{len(report.findings)} shown</span></div>"
    )


def _entries(report: Report, known: frozenset[str], every: bool) -> str:
    most = len(report.entries) if every else markdown.MOST_ENTRIES
    rows = "".join(
        f"<tr><td>{f'<code>{escape(clean(e.code))}</code>' if e.code else ''}<small>{escape(clean(e.place))}</small></td>"
        f"<td>{rich(e.said, known) or 'Not answered'}</td><td>{rich(', '.join(e.findings), known)}</td></tr>"
        for e in report.entries[:most])
    more = len(report.entries) - most
    return ("<p>Where input from outside comes in, and what the reviewing agent says about each.</p>"
            '<div class="scroll"><table class="entries"><thead><tr><th>Entry point</th><th>Who can call it and what protects it'
            f"</th><th>Findings</th></tr></thead><tbody>{rows}</tbody></table></div>"
            + (f"<p>And {more} more in the JSON report.</p>" if more > 0 else ""))


def _coverage(report: Report) -> str:
    out = []
    if report.reviewed:
        share = report.lines_read / report.lines_in_scope if report.lines_in_scope else 0
        out.append(f"<p>Agents opened {report.lines_read:,} of {report.lines_in_scope:,} lines in scope ({share:.0%}), in "
                   f"{report.files_read} of {plural(report.files_in_scope, 'file')}. This is measured from what Spectra "
                   "served to them, not from what they say they read.</p>")
        rows = "".join(
            f'<tr><td>{escape(c.name)}</td><td class="bar"><div><i class="w{round(c.share * 100)}"></i></div></td>'
            f'<td class="num">{c.share:.0%}</td><td class="num">{c.read:,} of {c.planned:,}</td>'
            f'<td class="num">{c.findings}</td></tr>'
            for c in report.lenses)
        out.append('<div class="scroll"><table><thead><tr><th>Lens</th><th>Read</th><th></th><th class="num">Lines</th>'
                   f'<th class="num">Findings</th></tr></thead><tbody>{rows}</tbody></table></div>')
    else:
        out.append("<p>Static scan only: no agent read the code, so logic and permission defects were not looked for.</p>")
    gaps = markdown.gaps(report)
    if gaps:
        out.append("<h3>Not covered</h3><ul>" + "".join(f"<li>{rich(g)}</li>" for g in gaps) + "</ul>")
    return "".join(out)


def render(report: Report, expanded: bool = False) -> str:
    known = skills.lenses()
    names = {i: lens.name for i, lens in known.items()}
    ids = frozenset(f.id for f in report.findings)
    hues = [lens.hue for lens in skills.built_in().values() if re.fullmatch(r"#[0-9a-fA-F]{6}", lens.hue)]
    widths = sorted({round(c.share * 100) for c in report.lenses})
    style = STYLE + "".join(f".band i:nth-child({n}){{background:{hue}}}" for n, hue in enumerate(hues, 1)) \
        + "".join(f".w{w}{{width:{w}%}}" for w in widths)

    tiles = "".join(
        f'<button type="button" class="tile" value="{s}" aria-pressed="false"{"" if report.counts[s] else " disabled"}>'
        f"<b>{report.counts[s]}</b><span>{_icon(s)}{s.capitalize()}</span></button>" for s in SEVERITIES)
    top = [
        f'<h1>{escape(clean(report.name))}</h1><p class="headline">{escape(report.headline)}</p>',
        f'<p class="about">{escape(clean(markdown.about(report)))}</p>',
    ]
    if report.findings:
        top.append(f'<div class="tiles" role="group" aria-label="Show only these severities">{tiles}</div>')
    if not report.complete:
        top.append('<p class="notice"><strong>This audit did not finish.</strong> Results are partial. The coverage section '
                   "says what is missing.</p>")
    main = []
    if report.summary.get("overview"):
        main.append(f"<h2>Overview</h2><p>{rich(report.summary['overview'], ids)}</p>")
    if report.summary.get("priorities"):
        main.append("<h2>What to do first</h2><ol>" + "".join(
            f"<li>{rich(p, ids)}</li>" for p in report.summary["priorities"]) + "</ol>")
    if report.summary.get("chains"):
        main.append("<h2>Findings that combine</h2><ul>" + "".join(
            f"<li>{rich(c, ids)}</li>" for c in report.summary["chains"]) + "</ul>")
    if report.findings:
        main.append(f"<section><h2>Findings</h2>{_tools(report, names)}"
                    + "".join(_finding(report, f, names, ids, expanded) for f in report.findings)
                    + '<p class="empty" id="none" hidden>No finding matches these filters.</p>'
                    '<p class="hint">To fix one, tell a connected coding agent: '
                    f"<code>Fix {escape(report.findings[0].id)} from the last Spectra audit</code></p></section>")
    else:
        main.append("<h2>Findings</h2><p>Nothing was found by the checks that ran. The coverage below says what they were, "
                    "because an audit cannot prove that no defects are left.</p>")
    if report.summary.get("strengths"):
        main.append("<h2>What is sound</h2><ul>" + "".join(f"<li>{rich(s)}</li>" for s in report.summary["strengths"]) + "</ul>")
    if report.entries:
        main.append(f"<h2>Entry points</h2>{_entries(report, ids, expanded)}")
    main.append(f"<h2>Coverage</h2>{_coverage(report)}")
    for title, items, reason in (("Looked at and ruled out", report.refuted, "verdict"),
                                 ("Accepted earlier", report.suppressed, "suppressed")):
        if items:
            main.append(f"<h2>{title}</h2><ul>" + "".join(
                f"<li>{escape(f.id)} {rich(f.title)} <code>{escape(clean(f.location))}</code>: "
                f"{rich(one_line(getattr(f, reason), 500))}</li>" for f in items) + "</ul>")
    policy = (f"default-src 'none'; style-src '{_hash(style)}'; script-src '{_hash(SCRIPT)}'; img-src data:; "
              "base-uri 'none'; form-action 'none'")
    mark = ('<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.6" '
            'stroke-linejoin="round"><path d="M12 3 22 20H2z"/>'
            '<path d="M1 13.5 8.2 11M15.6 10.6l7.4 1.2M16.4 12.4l6.6 3.4"/></svg>')
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
        f"<title>Spectra audit: {escape(clean(report.name))}</title><style>{style}</style></head>"
        f'<body><div class="band" aria-hidden="true">{"<i></i>" * len(hues)}</div>'
        f'<header><div class="mark">{mark}Spectra audit</div>{"".join(top)}</header>'
        f'<main>{"".join(main)}</main>'
        f"<footer>{escape(markdown.footer(report))}</footer><script>{SCRIPT}</script></body></html>\n"
    )
