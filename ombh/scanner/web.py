"""Additional web checks: HTTP methods, path traversal, CRLF, host header, CSRF, backup files, NoSQL, XXE."""

from __future__ import annotations

import html
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode, urljoin, urlparse, urlunparse

from .. import payloads as payload_lib
from ..models import Finding
from .base import Check, DiscoveredEndpoint, ScanContext, register
from .scan_utils import collect_targets, query_params

TRAVERSAL_PARAM_HINTS = (
    "file", "path", "page", "template", "doc", "download", "image", "img",
    "name", "dir", "folder", "lang", "view", "include", "resource", "attachment",
)
TRAVERSAL_PAYLOADS = payload_lib.get_payloads("path_traversal", limit=9)
PASSWD_MARKERS = ("root:x:0:0:", "root:*:0:0:", "daemon:x:1:1:")
WIN_INI_MARKERS = ("[extensions]", "[fonts]")
CRLF_PAYLOADS = payload_lib.get_payloads("crlf", limit=5)
CRLF_PAYLOAD = CRLF_PAYLOADS[0]
CRLF_MARKER = "ombh-crlf-yes"
EVIL_HOST = "evil.ombh.invalid"
DANGEROUS_METHODS = ("PUT", "DELETE", "PATCH", "CONNECT")

BACKUP_PATHS = [
    ("/backup.sql", "SQL backup dump exposed", "critical", "CWE-530", ("insert into", "create table")),
    ("/db.sql", "SQL backup dump exposed", "critical", "CWE-530", ("insert into", "create table")),
    ("/dump.sql", "SQL backup dump exposed", "critical", "CWE-530", ("insert into", "create table")),
    ("/database.sql", "SQL backup dump exposed", "critical", "CWE-530", ("insert into", "create table")),
    ("/backup.zip", "Backup archive exposed", "high", "CWE-530", ("pk\x03\x04",)),
    ("/site.zip", "Backup archive exposed", "high", "CWE-530", ("pk\x03\x04",)),
    ("/index.php.bak", "Source backup file exposed", "high", "CWE-530", ("<?php",)),
    ("/config.php.bak", "Configuration backup file exposed", "high", "CWE-530", ("<?php", "password", "db_")),
    ("/web.config", "IIS configuration exposed", "high", "CWE-538", ("<configuration",)),
    ("/composer.json", "Composer manifest exposed", "low", "CWE-200", ('"require"', '"name"')),
    ("/package.json", "Package manifest exposed", "info", "CWE-200", ('"dependencies"', '"name"')),
    ("/.git/config", "Git configuration exposed", "high", "CWE-527", ("[core]",)),
    ("/Dockerfile", "Dockerfile exposed", "medium", "CWE-538", ("from ",)),
    ("/.svn/entries", "Subversion metadata exposed", "high", "CWE-527", ("svn",)),
]
NOSQL_ERROR_SIGNATURES = [
    "mongoerror", "mongodb", "bson", "casterror", "e11000", "json parse error",
    "$where", "unknown top level operator", "invalid operator", "bad query",
]
NOSQL_PAYLOADS = payload_lib.get_payloads("nosql", limit=8)
CSRF_FIELD_HINTS = ("csrf", "xsrf", "token", "authenticity", "_token", "requestverificationtoken")
XXE_MARKERS = ("root:x:0:0:", "root:*:0:0:", "daemon:x:1:1:")


def _param_url(ep: DiscoveredEndpoint, param: str, value: str) -> tuple[str, str, dict[str, str] | None]:
    if ep.method == "GET":
        q = query_params(ep.url)
        q[param] = value
        parsed = urlparse(ep.url)
        return "GET", urlunparse(parsed._replace(query=urlencode(q))), None
    fields = dict(ep.form_fields)
    fields[param] = value
    return ep.method, ep.url, fields


def _probe_param(ctx: ScanContext, ep: DiscoveredEndpoint, param: str, value: str):
    method, url, form = _param_url(ep, param, value)
    if method == "GET":
        return ctx.client.get(url)
    return ctx.client.request(method, url, form=form)


@register
class HttpMethodsCheck(Check):
    name = "http_methods"
    bug_class = "misconfig.http_methods"
    risk = "active"
    description = "TRACE and dangerous HTTP methods enabled on the target"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        opts = ctx.client.request("OPTIONS", ctx.base_url)
        allow = opts.header("allow")
        methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
        if "TRACE" in methods or not allow:
            trace = ctx.client.request("TRACE", ctx.base_url, headers={"X-Ombh-Trace": "ombh-trace-marker"})
            if trace.status == 200 and "ombh-trace-marker" in trace.body:
                findings.append(
                    Finding(
                        title="HTTP TRACE method enabled (Cross-Site Tracing)",
                        bug_class="misconfig.trace_enabled",
                        severity="medium",
                        url=ctx.base_url,
                        method="TRACE",
                        confidence="confirmed",
                        description="The server echoes the request in the TRACE response, enabling XST and cookie theft in legacy browsers.",
                        remediation="Disable the TRACE method at the web server or reverse proxy.",
                        cwe="CWE-693",
                        evidence=[trace.evidence()],
                        tags=["misconfig", "http_methods"],
                    )
                )
        dangerous = sorted(methods & set(DANGEROUS_METHODS))
        if dangerous:
            findings.append(
                Finding(
                    title=f"Dangerous HTTP methods advertised: {', '.join(dangerous)}",
                    bug_class="misconfig.dangerous_methods",
                    severity="low",
                    url=ctx.base_url,
                    method="OPTIONS",
                    parameter="Allow",
                    confidence="likely",
                    description=f"OPTIONS returned Allow: {allow}.",
                    impact="Unneeded write methods expand the attack surface if access control is weak.",
                    remediation="Restrict allowed methods per route and disable unused verbs at the edge.",
                    cwe="CWE-650",
                    evidence=[opts.evidence()],
                    tags=["misconfig", "http_methods"],
                )
            )
        return findings


@register
class PathTraversalCheck(Check):
    name = "path_traversal"
    bug_class = "injection.path_traversal"
    risk = "active"
    description = "Local file inclusion / path traversal via file-like parameters"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        extra = set(ctx.recipe.get("path_traversal_params") or [])
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                low = param.lower()
                if param not in extra and not any(h in low for h in TRAVERSAL_PARAM_HINTS):
                    continue
                baseline = _probe_param(ctx, ep, param, "ombh-missing-file.txt")
                if baseline.status == 0:
                    continue
                for payload in TRAVERSAL_PAYLOADS:
                    resp = _probe_param(ctx, ep, param, payload)
                    low_body = resp.body.lower()
                    hit = any(m in resp.body for m in PASSWD_MARKERS) or (
                        any(m in low_body for m in WIN_INI_MARKERS) and "for 16-bit app support" in low_body
                    )
                    if hit and not any(m in baseline.body for m in PASSWD_MARKERS):
                        findings.append(
                            Finding(
                                title=f"Path traversal / local file inclusion in parameter '{param}'",
                                bug_class=self.bug_class,
                                severity="critical",
                                url=ep.url,
                                method=ep.method,
                                parameter=param,
                                confidence="confirmed",
                                description=f"Payload {payload!r} returned the contents of a system file.",
                                impact="Disclosure of arbitrary server files, source code and secrets.",
                                remediation="Resolve paths against a fixed base directory, reject '..' and use an allowlist of file identifiers.",
                                cwe="CWE-22",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                evidence=[baseline.evidence("baseline"), resp.evidence(f"payload: {payload}")],
                                tags=["lfi", "path_traversal"],
                            )
                        )
                        break
        return findings


@register
class CrlfInjectionCheck(Check):
    name = "crlf_injection"
    bug_class = "injection.crlf"
    risk = "active"
    description = "CRLF injection into response headers via parameters"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                baseline = _probe_param(ctx, ep, param, "ombh1")
                if baseline.status == 0:
                    continue
                hit = False
                for payload in CRLF_PAYLOADS:
                    resp = _probe_param(ctx, ep, param, payload)
                    injected_header = resp.header("x-ombh-injected")
                    if CRLF_MARKER in injected_header:
                        findings.append(
                            Finding(
                                title=f"CRLF / HTTP header injection in parameter '{param}'",
                                bug_class=self.bug_class,
                                severity="high",
                                url=ep.url,
                                method=ep.method,
                                parameter=param,
                                confidence="confirmed",
                                description=f"CRLF sequence in '{param}' injected a new response header (X-Ombh-Injected).",
                                impact="Response splitting, cache poisoning, XSS and session fixation.",
                                remediation="Reject control characters in inputs used in headers and use framework header APIs.",
                                cwe="CWE-93",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                evidence=[baseline.evidence("baseline"), resp.evidence(f"CRLF payload: {payload!r}")],
                                tags=["crlf", "injection"],
                            )
                        )
                        hit = True
                        break
                if hit:
                    break
        return findings


@register
class HostHeaderInjectionCheck(Check):
    name = "host_header"
    bug_class = "misconfig.host_header_injection"
    risk = "active"
    description = "Host / X-Forwarded-Host reflection enabling password-reset poisoning"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        baseline = ctx.client.get(ctx.base_url)
        if baseline.status == 0 or EVIL_HOST in baseline.body:
            return findings
        probes = [
            ("X-Forwarded-Host", {"X-Forwarded-Host": EVIL_HOST}),
            ("Host", {"Host": EVIL_HOST}),
            ("Forwarded", {"Forwarded": f"host={EVIL_HOST}"}),
        ]
        for label, headers in probes:
            resp = ctx.client.get(ctx.base_url, headers=headers)
            if resp.status != 0 and EVIL_HOST in resp.body:
                findings.append(
                    Finding(
                        title=f"Host header injection via {label} reflected in response",
                        bug_class=self.bug_class,
                        severity="medium",
                        url=resp.url,
                        method="GET",
                        parameter=label,
                        confidence="confirmed",
                        description=f"Supplying {label}: {EVIL_HOST} caused the attacker host to appear in the response body.",
                        impact="Cache poisoning and password-reset link poisoning that can lead to account takeover.",
                        remediation="Use a configured canonical host; ignore client-supplied Host/X-Forwarded-* headers for URL generation.",
                        cwe="CWE-644",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                        evidence=[baseline.evidence("baseline"), resp.evidence(f"{label}: {EVIL_HOST}")],
                        tags=["host_header", "misconfig"],
                    )
                )
                break
        return findings


@register
class CsrfCheck(Check):
    name = "csrf"
    bug_class = "csrf.missing_token"
    risk = "safe"
    description = "State-changing forms without anti-CSRF tokens"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        for form in ctx.discovery.forms[:20]:
            if (form.get("method") or "GET").upper() != "POST":
                continue
            url = form.get("url") or ""
            if not url or url in seen:
                continue
            seen.add(url)
            names = [str(i.get("name", "")).lower() for i in form.get("inputs", [])]
            if any(any(h in name for h in CSRF_FIELD_HINTS) for name in names):
                continue
            findings.append(
                Finding(
                    title=f"POST form without anti-CSRF token: {url}",
                    bug_class=self.bug_class,
                    severity="medium",
                    url=url,
                    method="POST",
                    parameter=",".join(names),
                    confidence="likely",
                    description=(
                        f"Form at {url} submits via POST with fields {names} and no csrf/xsrf/token field. "
                        "If the session cookie is sent automatically and SameSite is not Lax/Strict, cross-site requests are accepted."
                    ),
                    impact="An attacker site can submit state-changing requests as the logged-in victim.",
                    remediation="Require a per-session CSRF token on state-changing forms and set SameSite=Lax/Strict cookies.",
                    cwe="CWE-352",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
                    evidence=[{"notes": f"form fields: {names}"}],
                    tags=["csrf"],
                )
            )
        return findings


@register
class BackupFilesCheck(Check):
    name = "backup_files"
    bug_class = "exposure.backup_file"
    risk = "safe"
    description = "Backup, dump, source and VCS files reachable over HTTP"

    def run(self, ctx: ScanContext) -> list[Finding]:
        origin = ctx.client.origin(ctx.base_url)
        findings: list[Finding] = []
        for path, title, severity, cwe, markers in BACKUP_PATHS:
            url = urljoin(origin + "/", path.lstrip("/"))
            try:
                resp = ctx.client.get(url)
            except Exception:
                continue
            if resp.status != 200:
                continue
            ctype = resp.header("content-type").lower()
            if "html" in ctype and "<html" in resp.body.lower():
                continue
            body_low = resp.body.lower()
            if not any(m in body_low for m in markers):
                continue
            findings.append(
                Finding(
                    title=title,
                    bug_class=self.bug_class,
                    severity=severity,
                    url=url,
                    method="GET",
                    confidence="confirmed",
                    description=f"{path} returned HTTP 200 with backup/configuration content.",
                    impact="Source code, credentials or full database dumps can be downloaded without authentication.",
                    remediation="Remove backup files from web roots and block common backup extensions at the proxy.",
                    cwe=cwe,
                    evidence=[resp.evidence()],
                    tags=["exposure", "backup"],
                )
            )
        return findings


def _nosql_error(body: str, payload: str = "") -> bool:
    low = html.unescape(body).lower()
    if payload:
        low = low.replace(html.unescape(payload).lower(), "")
    return any(sig in low for sig in NOSQL_ERROR_SIGNATURES)


@register
class NoSqlInjectionCheck(Check):
    name = "nosqli"
    bug_class = "injection.nosql"
    risk = "active"
    description = "Error-based NoSQL injection in query/form parameters"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                baseline = _probe_param(ctx, ep, param, "ombh1")
                if baseline.status == 0 or _nosql_error(baseline.body):
                    continue
                for payload in NOSQL_PAYLOADS:
                    resp = _probe_param(ctx, ep, param, payload)
                    if _nosql_error(resp.body, payload):
                        findings.append(
                            Finding(
                                title=f"NoSQL injection (error-based) in parameter '{param}'",
                                bug_class=self.bug_class,
                                severity="high",
                                url=ep.url,
                                method=ep.method,
                                parameter=param,
                                confidence="confirmed",
                                description=f"Payload {payload!r} triggered a database/query parser error.",
                                impact="Authentication bypass and extraction of arbitrary documents.",
                                remediation="Validate and type-cast inputs; never pass raw client objects into query operators.",
                                cwe="CWE-943",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                                evidence=[baseline.evidence("baseline"), resp.evidence(f"payload: {payload}")],
                                tags=["nosqli"],
                            )
                        )
                        break
        return findings


class _XxeCanaryHandler(BaseHTTPRequestHandler):
    hits: list[str] = []

    def do_GET(self) -> None:  # noqa: N802
        self.__class__.hits.append(self.path)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        return


@register
class XxeCheck(Check):
    name = "xxe"
    bug_class = "injection.xxe"
    risk = "active"
    description = "XML external entity injection on XML-accepting endpoints"

    def run(self, ctx: ScanContext) -> list[Finding]:
        endpoints = (ctx.recipe.get("xxe") or {}).get("endpoints") or []
        if not endpoints:
            return []
        findings: list[Finding] = []
        handler_cls = type("_RunXxeCanary", (_XxeCanaryHandler,), {"hits": []})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for raw in endpoints:
                url = raw if raw.startswith("http") else ctx.client.origin(ctx.base_url) + (raw if raw.startswith("/") else "/" + raw)
                token = secrets.token_hex(6)
                oob_url = f"http://127.0.0.1:{port}/{token}"
                xml = (
                    '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">'
                    f'<!ENTITY oob SYSTEM "{oob_url}">]><r>&xxe;&oob;</r>'
                )
                resp = ctx.client.request("POST", url, raw_body=xml, headers={"Content-Type": "application/xml"})
                if any(token in hit for hit in handler_cls.hits) or any(m in resp.body for m in XXE_MARKERS):
                    findings.append(
                        Finding(
                            title="XML external entity (XXE) injection",
                            bug_class=self.bug_class,
                            severity="critical",
                            url=url,
                            method="POST",
                            confidence="confirmed",
                            description="An XML document with external entities caused file disclosure or an outbound canary request.",
                            impact="Local file disclosure, SSRF and in some parsers remote code execution.",
                            remediation="Disable DTDs and external entities in the XML parser; prefer JSON.",
                            cwe="CWE-611",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
                            evidence=[resp.evidence("XXE payload")],
                            tags=["xxe"],
                        )
                    )
        finally:
            server.shutdown()
            server.server_close()
        return findings
