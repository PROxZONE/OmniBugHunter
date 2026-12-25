"""Report writers: Markdown, HTML, JSON, SARIF 2.1.0, HackerOne-style and government disclosure (VDP) submissions."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import __version__, branding, compliance
from ..models import SEVERITY_ORDER, Finding, redact_headers, redact_text
from ..store import cluster_findings, normalize_url, root_cause_key
from .html import render_html

SEVERITY_EMOJI = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in reversed(SEVERITY_ORDER)}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def render_markdown(
    findings: list[Finding],
    engagement: str = "engagement",
    stats: dict[str, Any] | None = None,
    scope_note: str = "",
    target: str = "",
) -> str:
    counts = severity_counts(findings)
    lines: list[str] = []
    lines.append(f"# Bug Bounty Report — {engagement}")
    lines.append("")
    lines.append(branding.MARKDOWN)
    lines.append("")
    lines.append(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    if target:
        lines.append(f"Target: `{target}`")
    if scope_note:
        lines.append(f"Authorization: {scope_note}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in reversed(SEVERITY_ORDER):
        lines.append(f"| {SEVERITY_EMOJI[sev]} | {counts[sev]} |")
    lines.append(f"| **Total** | **{len(findings)}** |")
    lines.append("")
    clusters = cluster_findings(findings)
    duplicates = len(findings) - len(clusters)
    lines.append(f"Root-cause clusters: {len(clusters)} · Duplicate findings grouped: {duplicates}")
    lines.append("")
    if stats and stats.get("requests_made") is not None:
        lines.append(
            f"Requests sent: {stats.get('requests_made', 0)} · Pages crawled: {stats.get('pages_crawled', 0)} · "
            f"Endpoints: {stats.get('endpoints_found', 0)} · Duration: {stats.get('elapsed_ms', 0) / 1000:.1f}s"
        )
        lines.append("")
    lines.append("## Findings Overview")
    lines.append("")
    lines.append("| # | Severity | Bug class | Title | Endpoint | CVSS |")
    lines.append("|---|---|---|---|---|---|")
    for i, f in enumerate(findings, 1):
        lines.append(
            f"| {i} | {SEVERITY_EMOJI[f.severity]} | `{f.bug_class}` | {_md(f.title)} | `{f.method} {_md(f.url)}` | {f.cvss_score or '-'} |"
        )
    lines.append("")
    multi = [c for c in clusters if c.duplicate_count > 0]
    if multi:
        lines.append("## Root-cause Clusters")
        lines.append("")
        lines.append("| Severity | Bug class | Endpoint | Parameter | Findings | Primary |")
        lines.append("|---|---|---|---|---|---|")
        for c in multi:
            p = c.primary
            lines.append(
                f"| {SEVERITY_EMOJI[p.severity]} | `{p.bug_class}` | `{p.method.upper()} {_md(normalize_url(p.url))}` | "
                f"`{_md(p.parameter) or '-'}` | {c.size} ({c.duplicate_count} duplicate) | `{p.id}` |"
            )
        lines.append("")
        lines.append(f"{len(clusters) - len(multi)} cluster(s) contain a single finding.")
        lines.append("")
    lines.append("---")
    lines.append("")
    cluster_of: dict[str, tuple[Any, bool]] = {}
    for c in clusters:
        for member in c.findings:
            cluster_of[member.id] = (c, member.id == c.primary.id)
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines.append(f"## {i}. {f.title}")
        lines.append("")
        lines.append(f"- **Severity:** {SEVERITY_EMOJI[f.severity]} (CVSS {f.cvss_score or 'n/a'} {f.cvss_vector})".rstrip())
        lines.append(f"- **Bug class:** `{f.bug_class}` ({f.cwe or 'CWE n/a'})")
        lines.append(f"- **Place:** `{f.url}`" if f.local else f"- **Endpoint:** `{f.method} {f.url}`")
        if f.parameter:
            lines.append(f"- **{'Rule' if f.local else 'Parameter'}:** `{f.parameter}`")
        lines.append(f"- **Confidence:** {f.confidence} · **Source:** {f.source} · **Status:** {f.status}")
        lines.append(f"- **Tested with:** {branding.BRAND}")
        cluster, is_primary = cluster_of[f.id]
        lines.append(f"- **Root cause:** `{root_cause_key(f)}` ({cluster.size} finding(s) in this cluster)")
        if not is_primary:
            lines.append(f"- **Duplicate:** grouped under primary finding `{cluster.primary.id}` ({_md(cluster.primary.url)})")
        lines.append("")
        if f.description:
            lines.append("### Description")
            lines.append("")
            lines.append(f.description)
            lines.append("")
        if f.impact:
            lines.append("### Impact")
            lines.append("")
            lines.append(f.impact)
            lines.append("")
        if f.evidence:
            lines.append("### Evidence")
            lines.append("")
            for idx, ev in enumerate(f.evidence, 1):
                req = ev.get("request") or {}
                res = ev.get("response") or {}
                note = ev.get("notes") or ""
                if f.local:
                    lines += ["```text", redact_text(str(note), 900), "```", ""]
                    continue
                lines.append(f"**Request {idx}** {('- ' + note) if note else ''}")
                lines.append("")
                lines.append("```http")
                lines.append(f"{req.get('method', f.method)} {redact_text(str(req.get('url', f.url)), 600)}")
                for k, v in redact_headers(req.get("headers") or {}).items():
                    lines.append(f"{k}: {redact_text(str(v), 300)}")
                if req.get("body"):
                    lines.append("")
                    lines.append(redact_text(str(req["body"]), 600))
                lines.append("```")
                lines.append("")
                if res:
                    lines.append(f"**Response {idx}** — HTTP {res.get('status', '?')} ({ev.get('elapsed_ms', '?')} ms)")
                    lines.append("")
                    lines.append("```http")
                    for k in ("content-type", "location", "access-control-allow-origin", "access-control-allow-credentials", "set-cookie"):
                        if k in (res.get("headers") or {}):
                            lines.append(f"{k}: {redact_text(str(res['headers'][k]), 300)}")
                    lines.append("")
                    lines.append(redact_text(str(res.get("body", "")), 700))
                    lines.append("```")
                    lines.append("")
        if f.ai_review:
            lines.append("### AI Triage Review")
            lines.append("")
            ar = f.ai_review
            lines.append(f"- True positive: **{ar.get('is_true_positive')}** (confidence {ar.get('confidence')}, model {ar.get('model')})")
            lines.append(f"- Reason: {ar.get('reason')}")
            gate = ar.get("gate")
            if gate:
                status = "passed" if gate.get("passed") else "failed"
                failed = ", ".join(f"{k}: {v}" for k, v in (gate.get("reasons") or {}).items())
                lines.append(f"- Validation gate: **{status}** (confidence score {gate.get('confidence_score')})" + (f" — {failed}" if failed else ""))
            if ar.get("reproduction_steps"):
                lines.append("")
                lines.append("Reproduction steps from triage:")
                for n, step in enumerate(ar["reproduction_steps"], 1):
                    lines.append(f"{n}. {step}")
            lines.append("")
        if f.remediation:
            lines.append("### Remediation")
            lines.append("")
            lines.append(f.remediation)
            lines.append("")
        refs = compliance.references(f)
        lines.append("### Standards")
        lines.append("")
        lines.append("- " + " · ".join(x for x in (refs["owasp"], refs["owasp_api"] and "API " + refs["owasp_api"], *(f"NIST {n}" for n in refs["nist"]), refs.get("kev", "")) if x))
        lines.append("")
        lines.append("---")
        lines.append("")
    if (stats or {}).get("coverage"):
        lines += ["## What was read", "", *(f"- {note}" for note in (stats or {})["coverage"]), ""]
    skipped = (stats or {}).get("checks_skipped") or {}
    if skipped:
        lines.append("## Checks that did not run")
        lines.append("")
        lines += [f"- `{name}`: {reason}" for name, reason in sorted(skipped.items())]
        lines.append("")
    lines.append(f"{branding.MARKDOWN}. _Validate every finding manually before submitting._")
    lines.append("")
    return "\n".join(lines)


def _md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_json(findings: list[Finding], engagement: str = "engagement", stats: dict[str, Any] | None = None) -> str:
    clusters = cluster_findings(findings)
    payload = {
        "tool": "omnibughunter",
        "version": 1,
        **branding.JSON,
        "engagement": engagement,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": severity_counts(findings),
        "root_causes": {
            "clusters": len(clusters),
            "duplicates": len(findings) - len(clusters),
            "duplicate_groups": [c.to_dict() for c in clusters if c.duplicate_count > 0],
        },
        "stats": stats or {},
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _cluster_id(root_cause: str) -> str:
    return hashlib.sha1(root_cause.encode(), usedforsecurity=False).hexdigest()[:12]


def _triage_summary(findings: list[Finding]) -> dict[str, int]:
    triaged = [f for f in findings if f.ai_review]
    gates = [f.ai_review.get("gate") for f in triaged if f.ai_review.get("gate")]
    return {
        "triaged": len(triaged),
        "gate_passed": sum(1 for g in gates if g.get("passed")),
        "gate_failed": sum(1 for g in gates if not g.get("passed")),
        "confirmed": sum(1 for f in findings if f.confidence == "confirmed"),
    }


def _place(finding: Finding) -> dict[str, Any]:
    """Code findings point at a line, so that code hosting sites can show them next to it."""
    path, _, line = finding.url.partition("#L")
    if finding.local and line.isdigit():
        return {"artifactLocation": {"uri": path}, "region": {"startLine": int(line)}}
    return {"artifactLocation": {"uri": finding.url}}


def render_sarif(findings: list[Finding]) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    clusters = cluster_findings(findings)
    cluster_of: dict[str, tuple[Any, bool]] = {}
    for c in clusters:
        for member in c.findings:
            cluster_of[member.id] = (c, member.id == c.primary.id)
    for f in findings:
        if f.bug_class not in rules:
            rules[f.bug_class] = {
                "id": f.bug_class,
                "name": f.bug_class.replace(".", "_"),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": (f.description or f.title)[:1000]},
                "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe.split('-')[-1]}.html" if f.cwe.startswith("CWE-") else "",
                "properties": {"severity": f.severity, "cvss": f.cvss_score, "tags": [f.bug_class.split(".")[0]] + f.tags},
            }
        cluster, is_primary = cluster_of[f.id]
        gate = (f.ai_review or {}).get("gate") if f.ai_review else None
        result: dict[str, Any] = {
            "ruleId": f.bug_class,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.title}: {f.description[:500]}"},
            "locations": [{"physicalLocation": _place(f)}],
            "properties": {
                "severity": f.severity,
                "confidence": f.confidence,
                "parameter": f.parameter,
                "cvss": f.cvss_score,
                "tags": f.tags,
                "rootCause": cluster.root_cause,
                "clusterId": _cluster_id(cluster.root_cause),
                "clusterSize": cluster.size,
                "clusterPrimary": is_primary,
                "testedWith": branding.BRAND,
                "gatePassed": None if gate is None else bool(gate.get("passed")),
            },
            "fingerprints": {"omnibughunter/v1": f.id},
        }
        if not is_primary:
            result["relatedLocations"] = [
                {
                    "id": 1,
                    "message": {"text": f"Duplicate of primary finding {cluster.primary.id} for root cause {cluster.root_cause}"},
                    "physicalLocation": _place(cluster.primary),
                }
            ]
        results.append(result)
    triage = _triage_summary(findings)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": branding.NAME,
                        "fullName": branding.BRAND,
                        "organization": branding.MAKER,
                        "version": __version__,
                        "informationUri": branding.URL,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "summary": {
                        "total": len(findings),
                        "bySeverity": severity_counts(findings),
                        "clusters": len(clusters),
                        "duplicates": len(findings) - len(clusters),
                        "duplicateClusters": sum(1 for c in clusters if c.duplicate_count > 0),
                        "triageGatePassed": triage["gate_passed"],
                        "triageGateFailed": triage["gate_failed"],
                        "confirmed": triage["confirmed"],
                    }
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def render_hackerone(finding: Finding) -> str:
    ev_lines = []
    for i, ev in enumerate(finding.evidence, 1):
        req = ev.get("request") or {}
        res = ev.get("response") or {}
        if finding.local:
            ev_lines += ["```text", redact_text(str(ev.get("notes") or ""), 900), "```"]
            continue
        ev_lines.append(f"### Request {i}")
        ev_lines.append("```http")
        ev_lines.append(f"{req.get('method', finding.method)} {redact_text(str(req.get('url', finding.url)), 600)}")
        for k, v in redact_headers(req.get("headers") or {}).items():
            ev_lines.append(f"{k}: {redact_text(str(v), 300)}")
        if req.get("body"):
            ev_lines.append("")
            ev_lines.append(redact_text(str(req["body"]), 800))
        if res:
            ev_lines.append("```")
            ev_lines.append(f"### Response {i} — HTTP {res.get('status', '?')}")
            ev_lines.append("```http")
            for k in ("content-type", "location", "access-control-allow-origin", "set-cookie"):
                if k in (res.get("headers") or {}):
                    ev_lines.append(f"{k}: {redact_text(str(res['headers'][k]), 300)}")
            ev_lines.append("")
            ev_lines.append(redact_text(str(res.get("body", "")), 900))
        ev_lines.append("```")
    steps = []
    if finding.ai_review and finding.ai_review.get("reproduction_steps"):
        steps = [f"{i}. {s}" for i, s in enumerate(finding.ai_review["reproduction_steps"], 1)]
    elif finding.local:
        steps = [f"1. Open `{finding.url}`.", "2. Compare it with the evidence below."]
    else:
        steps = [
            f"1. Authenticate as a normal user and send: `{finding.method} {finding.url}`" + (f" with parameter `{finding.parameter}`" if finding.parameter else ""),
            "2. Use the request/response captured in the Evidence section below.",
            "3. Observe the behaviour described in Summary.",
        ]
    return "\n".join(
        [
            f"## {finding.title}",
            "",
            f"**Severity:** {SEVERITY_EMOJI[finding.severity]} · **CVSS:** {finding.cvss_score or 'n/a'} `{finding.cvss_vector}` · **CWE:** {finding.cwe or 'n/a'}",
            "",
            "### Summary",
            finding.description or finding.title,
            "",
            "### Steps To Reproduce",
            *steps,
            "",
            "### Impact",
            finding.impact or "See summary.",
            "",
            "### Supporting Material / References",
            *ev_lines,
            "",
            "### Remediation",
            finding.remediation or "See recommendation in the report.",
            "",
            "---",
            "",
            branding.MARKDOWN,
            "",
        ]
    )


def render_vdp(findings: list[Finding], engagement: str = "engagement", program: dict[str, Any] | None = None, contact: str = "") -> str:
    """A report in the shape government disclosure programs ask for: location, impact and steps, one section per cause."""
    program = program or {}
    clusters = cluster_findings(findings)
    lines = [
        "# Vulnerability report",
        "",
        branding.MARKDOWN,
        "",
        f"- **Reported to:** {program.get('report_to') or program.get('name') or 'fill in: contact from the policy page'}",
        f"- **Policy followed:** {program.get('policy_url') or program.get('reference') or 'fill in: address of the disclosure policy'}",
        f"- **Reporter:** {contact or 'fill in, or leave out to stay anonymous where the policy allows it'}",
        f"- **Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d')}",
        f"- **Problems in this report:** {len(clusters)}",
        "",
        "Confirm each line before you send this report, or change it:",
        "",
        "- [ ] Testing stayed inside the scope of the policy.",
        "- [ ] Exploitation stopped as soon as each problem was confirmed.",
        "- [ ] No data was kept beyond the shortened evidence below.",
        "- [ ] Nothing will be published before the time agreed with the owner.",
        "",
    ]
    for number, cluster in enumerate(clusters, 1):
        f = cluster.primary
        refs = compliance.references(f)
        request = (f.evidence[-1].get("request") or {}) if f.evidence else {}
        response = (f.evidence[-1].get("response") or {}) if f.evidence else {}
        lines += [
            f"## {number}. {f.title}",
            "",
            f"- **Where:** `{f.method} {f.url}`" + (f" (parameter `{f.parameter}`)" if f.parameter else ""),
            f"- **Severity:** {f.severity.capitalize()}" + (f", CVSS {f.cvss_score} `{f.cvss_vector}`" if f.cvss_vector else ""),
            f"- **Type:** {', '.join(x for x in (f.cwe, refs['owasp']) if x)}",
            f"- **Certainty:** {f.confidence}",
            f"- **Tested with:** {branding.BRAND}",
        ]
        if refs.get("kev"):
            lines.append(f"- **Urgent:** {refs['kev']}")
        if cluster.duplicate_count:
            lines.append("- **Also at:** " + ", ".join(f"`{d.url}`" for d in cluster.duplicates[:10]))
        lines += ["", "**What is wrong.** " + (f.description or f.title), "", "**Impact.** " + (f.impact or "See above."), "", "**Steps to reproduce**", ""]
        if f.local:
            lines += [f"1. Look at `{f.url}`:", "", "```text", redact_text(str(f.evidence[-1].get("notes", "") if f.evidence else ""), 900), "```", "", "**Suggested fix.** " + (f.remediation or "Contact the reporter for details."), ""]
            continue
        lines.append(f"1. Send this request: `{request.get('method', f.method)} {redact_text(str(request.get('url', f.url)), 600)}`")
        if request.get("body"):
            lines.append(f"   with the body `{redact_text(str(request['body']), 400)}`")
        lines.append(f"2. The server answers HTTP {response.get('status', '?')}. {f.evidence[-1].get('notes', '') if f.evidence else ''}".rstrip())
        lines += ["", "**Suggested fix.** " + (f.remediation or "Contact the reporter for details."), ""]
    lines += ["---", "", branding.MARKDOWN, ""]
    return "\n".join(lines)


def write_report(findings: list[Finding], path: str | Path, fmt: str = "md", **kwargs: Any) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fmt = fmt.lower()
    if fmt in ("md", "markdown"):
        content = render_markdown(findings, **kwargs)
    elif fmt == "json":
        content = render_json(findings, **{k: v for k, v in kwargs.items() if k in ("engagement", "stats")})
    elif fmt == "sarif":
        content = render_sarif(findings)
    elif fmt == "html":
        content = render_html(findings, **kwargs)
    elif fmt == "vdp":
        content = render_vdp(findings, **{k: v for k, v in kwargs.items() if k in ("engagement", "program", "contact")})
    else:
        raise ValueError(f"unsupported report format: {fmt}")
    p.write_text(content, encoding="utf-8")
    return p
