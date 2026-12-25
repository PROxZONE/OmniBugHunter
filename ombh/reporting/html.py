"""One-file HTML report: no external files, no network requests, safe to open and to print."""

from __future__ import annotations

import base64
import hashlib
import html
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .. import __version__, branding, compliance
from ..models import SEVERITY_ORDER, Finding, redact_headers, redact_text
from ..store import cluster_findings

_LEVELS = tuple(reversed(SEVERITY_ORDER))
_ICONS = {"critical": "▲▲", "high": "▲", "medium": "◆", "low": "▼", "info": "●"}
_SHOWN_HEADERS = ("content-type", "location", "server", "access-control-allow-origin", "access-control-allow-credentials", "set-cookie")

_CSS = """
:root{color-scheme:light;--bg:#f5f6f8;--card:#fff;--ink:#191919;--muted:#5f6368;--line:#e1e4e8;--accent:#1b64be;--code:#f3f5f7;
--critical:#dc3c3d;--high:#f18a59;--medium:#fbb315;--low:#257de0;--info:#8b949e}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#111315;--card:#191b1e;--ink:#efefef;--muted:#a3a8ae;--line:#2d3136;--accent:#6aabf1;--code:#121416;--low:#338ced}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 20px 64px}
header{border-bottom:3px solid var(--accent);padding-bottom:18px;margin-bottom:24px}
.brand{display:flex;align-items:center;gap:12px;margin:0 0 20px}.brand svg{flex:none}.brand a{color:var(--ink);text-decoration:none;font-size:18px;font-weight:700;line-height:1.25}
.brand span{display:block;color:var(--muted);font-size:13px}
h1{font-size:26px;margin:0 0 4px;line-height:1.25}h2{font-size:19px;margin:36px 0 12px}h3{font-size:14px;margin:18px 0 6px}
p{margin:6px 0}.muted{color:var(--muted)}a{color:var(--accent)}
dl.meta{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:14px 0 0}dl.meta dt{color:var(--muted)}dl.meta dd{margin:0;overflow-wrap:anywhere}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.tile b{display:block;font-size:26px;line-height:1.2;font-variant-numeric:tabular-nums}
.level{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.level i{font-style:normal;font-size:11px;letter-spacing:-1px;min-width:16px;text-align:center;color:var(--c)}
.tile.sev{border-top:4px solid var(--c)}
.critical{--c:var(--critical)}.high{--c:var(--high)}.medium{--c:var(--medium)}.low{--c:var(--low)}.info{--c:var(--info)}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}th{font-size:13px;color:var(--muted);font-weight:600}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
td.url{overflow-wrap:anywhere;min-width:200px}
.columns{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:12px;align-items:start}
.first table{min-width:760px}
.tools{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 12px}
.tools input{flex:1 1 220px;padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink);font:inherit}
.tools button{padding:7px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink);font:inherit;cursor:pointer}
.tools button[aria-pressed=false]{opacity:.45;text-decoration:line-through}
details.finding{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--c);border-radius:10px;margin:0 0 12px}
details.finding>summary{cursor:pointer;padding:12px 16px;display:grid;grid-template-columns:96px 1fr auto;gap:4px 12px;align-items:baseline}
details.finding>summary strong{overflow-wrap:anywhere}details.finding>summary .muted{grid-column:2/4;overflow-wrap:anywhere;font-size:13px}
.body{padding:0 16px 16px;border-top:1px solid var(--line)}
pre{background:var(--code);border:1px solid var(--line);border-radius:8px;padding:10px 12px;overflow-x:auto;font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:6px 0}
.tag{display:inline-block;border:1px solid var(--line);border-radius:20px;padding:1px 9px;font-size:12px;margin:2px 4px 2px 0}
.empty{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px}
footer{margin-top:40px;color:var(--muted);font-size:13px}
@media (max-width:640px){details.finding>summary{grid-template-columns:1fr}details.finding>summary .muted{grid-column:1}dl.meta{grid-template-columns:1fr}dl.meta dd{margin-bottom:6px}}
@media print{body{background:#fff}.tools{display:none}details.finding{break-inside:avoid}main{max-width:none;padding:0}}
"""

_JS = """
(function(){
var box=document.getElementById('q'),cards=[].slice.call(document.querySelectorAll('details.finding')),off={};
function show(){var t=box.value.toLowerCase(),n=0;cards.forEach(function(c){var ok=!off[c.dataset.level]&&c.textContent.toLowerCase().indexOf(t)>-1;c.hidden=!ok;if(ok)n++});
document.getElementById('shown').textContent=n+' of '+cards.length+' shown'}
if(!box)return;box.addEventListener('input',show);
document.querySelectorAll('[data-toggle]').forEach(function(b){b.addEventListener('click',function(){var l=b.dataset.toggle;off[l]=!off[l];b.setAttribute('aria-pressed',String(!off[l]));show()})});
document.getElementById('all').addEventListener('click',function(){var open=cards.some(function(c){return !c.open&&!c.hidden});cards.forEach(function(c){c.open=open})});
function jump(){var c=document.getElementById(location.hash.slice(1));if(c&&c.matches('details')){c.open=true;c.scrollIntoView()}}
window.addEventListener('hashchange',jump);jump();
window.addEventListener('beforeprint',function(){cards.forEach(function(c){c.open=true})});
})();
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _level(severity: str) -> str:
    return f'<span class="level {severity}"><i aria-hidden="true">{_ICONS[severity]}</i>{severity.capitalize()}</span>'


def _link(url: str) -> str:
    """Only http(s) links are clickable, and they never tell the target where the reader came from."""
    if urlsplit(url).scheme in ("http", "https"):
        return f'<a href="{_e(url)}" rel="noreferrer noopener">{_e(url)}</a>'
    return _e(url)


def _exchange(finding: Finding, item: dict[str, Any], number: int) -> str:
    if finding.local:
        return f"<h3>Evidence</h3><pre>{_e(redact_text(str(item.get('notes') or ''), 1200))}</pre>"
    req, res = item.get("request") or {}, item.get("response") or {}
    lines = [f"{req.get('method', finding.method)} {redact_text(str(req.get('url', finding.url)), 600)}"]
    lines += [f"{k}: {redact_text(str(v), 300)}" for k, v in redact_headers(req.get("headers") or {}).items()]
    if req.get("body"):
        lines += ["", redact_text(str(req["body"]), 800)]
    out = [f"<h3>Request {number}{': ' + _e(item['notes']) if item.get('notes') else ''}</h3><pre>{_e(chr(10).join(lines))}</pre>"]
    if res:
        headers = res.get("headers") or {}
        lines = [f"HTTP {res.get('status', '?')} in {item.get('elapsed_ms', '?')} ms"]
        lines += [f"{k}: {redact_text(str(headers[k]), 300)}" for k in _SHOWN_HEADERS if k in headers]
        lines += ["", redact_text(str(res.get("body", "")), 1200)]
        out.append(f"<h3>Response {number}</h3><pre>{_e(chr(10).join(lines))}</pre>")
    return "".join(out)


def _finding(finding: Finding, number: int, note: str) -> str:
    refs = compliance.references(finding)
    tags = [refs["owasp"], refs["owasp_api"] and "API " + refs["owasp_api"], *refs["nist"], finding.cwe, refs.get("kev", "")]
    parts = [
        f'<details class="finding {finding.severity}" id="f{number}" data-level="{finding.severity}"><summary>{_level(finding.severity)}'
        f"<strong>{_e(finding.title)}</strong><span>{'CVSS ' + _e(finding.cvss_score) if finding.cvss_score else ''}</span>"
        f'<span class="muted">{"" if finding.local else _e(finding.method) + " "}{_e(finding.url)}{" · " + _e(finding.parameter) if finding.parameter else ""}</span></summary><div class="body">',
        '<dl class="meta">',
        f"<dt>Place</dt><dd>{_e(finding.url)}</dd>" if finding.local else f"<dt>Address</dt><dd>{_e(finding.method)} {_link(finding.url)}</dd>",
        f"<dt>{'Rule' if finding.local else 'Parameter'}</dt><dd>{_e(finding.parameter)}</dd>" if finding.parameter else "",
        f"<dt>Certainty</dt><dd>{_e(finding.confidence)}</dd>",
        f"<dt>Type</dt><dd>{_e(finding.bug_class)}</dd>",
        f"<dt>Tested with</dt><dd>{branding.BRAND}</dd>",
        f"<dt>CVSS 3.1</dt><dd>{_e(finding.cvss_score)} {_e(finding.cvss_vector)}</dd>" if finding.cvss_vector else "",
        f"<dt>Note</dt><dd>{_e(note)}</dd>" if note else "",
        "</dl>",
    ]
    for title, text in (("What is wrong", finding.description), ("What an attacker can do", finding.impact), ("How to fix it", finding.remediation)):
        if text:
            parts.append(f"<h3>{title}</h3><p>{_e(text)}</p>")
    review = finding.ai_review
    if review:
        parts.append(f"<h3>AI review</h3><p>{'Real problem' if review.get('is_true_positive') else 'Not a real problem'} (confidence {_e(review.get('confidence'))}). {_e(review.get('reason', ''))}</p>")
    parts.append("<h3>Standards</h3><p>" + "".join(f'<span class="tag">{_e(t)}</span>' for t in tags if t) + "</p>")
    parts += [_exchange(finding, item, i) for i, item in enumerate(finding.evidence, 1)]
    parts.append("</div></details>")
    return "".join(parts)


def _table(head: tuple[str, ...], rows: list[tuple[str, ...]], numeric: tuple[int, ...] = ()) -> str:
    cell = lambda i, v: f'<td class="num">{v}</td>' if i in numeric else f"<td>{v}</td>"  # noqa: E731
    return (
        '<div class="wrap"><table><thead><tr>' + "".join(f'<th class="num">{h}</th>' if i in numeric else f"<th>{h}</th>" for i, h in enumerate(head)) + "</tr></thead><tbody>"
        + "".join("<tr>" + "".join(cell(i, v) for i, v in enumerate(row)) + "</tr>" for row in rows) + "</tbody></table></div>"
    )


def _coverage(stats: dict[str, Any]) -> str:
    """What ran, and just as clearly what did not."""
    out = []
    skipped, limits, errors = stats.get("checks_skipped") or {}, stats.get("limits") or {}, stats.get("errors") or []
    if not stats.get("active", True):
        out.append("<p><strong>Safe mode:</strong> only harmless reading requests were sent. Injection, access control and similar attacks were not tested.</p>")
    if stats.get("coverage"):
        out.append("<p>What was read:</p><ul>" + "".join(f"<li>{_e(n)}</li>" for n in stats["coverage"]) + "</ul>")
    if stats.get("finished") is False:
        out.append("<p><strong>This scan stopped early.</strong> Some checks did not finish, so missing findings prove nothing.</p>")
    if stats.get("checks_run"):
        out.append(f"<p>{len(stats['checks_run'])} checks ran at depth “{_e(stats.get('depth', 'normal'))}”: <span class=\"muted\">{_e(', '.join(stats['checks_run']))}</span></p>")
    notes = list(limits.get("notes") or [])
    if notes:
        out.append("<p>Limits of this engagement:</p><ul>" + "".join(f"<li>{_e(n)}</li>" for n in notes) + "</ul>")
    if skipped:
        out.append("<h3>Checks that did not run</h3>" + _table(("Check", "Reason"), [(_e(k), _e(v)) for k, v in sorted(skipped.items())]))
    if errors:
        out.append("<h3>Problems during the scan</h3><ul>" + "".join(f"<li>{_e(x)}</li>" for x in errors[:20]) + "</ul>")
    return "".join(out)


def render_html(
    findings: list[Finding], engagement: str = "engagement", stats: dict[str, Any] | None = None, scope_note: str = "", target: str = ""
) -> str:
    stats = stats or {}
    clusters = cluster_findings(findings)
    counts = {s: sum(1 for f in findings if f.severity == s) for s in _LEVELS}
    notes = {}
    for cluster in clusters:
        for member in cluster.duplicates:
            notes[member.id] = f"Same cause as: {cluster.primary.title} at {cluster.primary.url}"
    targets = stats.get("targets") or ([target] if target else [])
    meta = [("Target", "<br>".join(_link(t) for t in targets)), ("Permission", _e(scope_note)), ("Created", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))]
    if stats.get("requests_made"):
        meta.append(("Scan", f"{stats['requests_made']} requests, {stats.get('pages_crawled', 0)} pages, {stats.get('endpoints_found', 0)} endpoints, {stats.get('elapsed_ms', 0) / 1000:.0f} seconds"))
    technologies = stats.get("technologies") or {}
    if technologies:
        meta.append(("Technologies", _e(", ".join(f"{k} {v}".strip() for k, v in sorted(technologies.items())))))
    tiles = "".join(f'<div class="tile sev {s}">{_level(s)}<b>{counts[s]}</b></div>' for s in _LEVELS)
    number = {f.id: i for i, f in enumerate(findings, 1)}
    first = [c.primary for c in clusters if c.primary.severity in ("critical", "high") or "known-exploited" in c.primary.tags][:10]
    body = [
        f'<header><div class="brand">{branding.LOGO}<div><a href="{branding.URL}" rel="noreferrer noopener">{branding.BRAND}</a>'
        f'<span>Tested with version {__version__}</span></div></div><p class="muted">Security test report</p><h1>{_e(engagement)}</h1><dl class="meta">'
        + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in meta if v) + "</dl></header>",
        f'<section class="tiles">{tiles}</section>',
        f'<p class="muted">{len(findings)} findings with {len(clusters)} separate causes.</p>' if findings else "",
    ]
    if first:
        rows = [(_level(f.severity), f'<a href="#f{number[f.id]}">{_e(f.title)}</a>', _e(f.url), _e(f.remediation)) for f in first]
        body.append("<h2>Fix these first</h2><div class=\"first\">" + _table(("Level", "Problem", "Where", "Fix"), rows) + "</div>")
    body.append("<h2>Findings</h2>")
    if findings:
        buttons = "".join(f'<button type="button" data-toggle="{s}" aria-pressed="true">{_level(s)}</button>' for s in _LEVELS if counts[s])
        body.append(f'<div class="tools"><input id="q" type="search" placeholder="Search findings" aria-label="Search findings">{buttons}<button type="button" id="all">Open or close all</button></div><p class="muted" id="shown" role="status"></p>')
        body += [_finding(f, i, notes.get(f.id, "")) for i, f in enumerate(findings, 1)]
        overview = compliance.summary(findings)
        body.append('<h2>Findings by standard</h2><div class="columns">')
        for title, group in (("OWASP Top 10:2025", "owasp"), ("OWASP API Security Top 10:2023", "owasp_api"), ("NIST SP 800-53 controls", "nist")):
            if overview[group]:
                rows = [(_e(name.replace(":2025", "").replace(":2023", "")), str(count)) for name, count in overview[group].items()]
                body.append(_table((title, "Findings"), rows, numeric=(1,)))
        body.append("</div>")
    else:
        body.append('<div class="empty">No problems were found by the checks that ran. That does not prove that the system is secure.</div>')
    coverage = _coverage(stats)
    if coverage:
        body.append("<h2>What was and was not tested</h2>" + coverage)
    body.append(f"<footer><strong>{branding.TESTED}</strong>, version {__version__}, {_link(branding.URL)}<br>Check every finding by hand before you act on it. This file can hold sensitive details; share it with care.</footer>")
    digest = base64.b64encode(hashlib.sha256(_JS.encode()).digest()).decode()
    policy = f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{policy}"><meta name="referrer" content="no-referrer"><title>{_e(engagement)} security test report | {branding.BRAND}</title>'
        f"<style>{_CSS}</style></head><body><main>{''.join(body)}</main><script>{_JS}</script></body></html>\n"
    )

