"""Open redirect and SSRF (canary-confirmed) checks."""

from __future__ import annotations

import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ..models import Finding
from .base import Check, DiscoveredEndpoint, ScanContext, register
from .scan_utils import collect_targets, query_params

REDIRECT_PARAMS = {
    "next", "url", "redirect", "redirect_uri", "redirecturl", "return", "returnurl",
    "returnto", "dest", "destination", "continue", "callback", "goto", "target", "r", "u", "to",
}
SSRF_PARAMS = {
    "url", "uri", "link", "src", "dest", "destination", "callback", "webhook", "image",
    "img", "fetch", "proxy", "host", "site", "domain", "file", "path", "page", "endpoint", "target",
}
EVIL = "https://evil.ombh.invalid/redirect"


def _with_param(ep: DiscoveredEndpoint, param: str, value: str) -> tuple[str, str, dict | None]:
    if ep.method == "GET":
        q = query_params(ep.url)
        q[param] = value
        parsed = urlparse(ep.url)
        return "GET", urlunparse(parsed._replace(query=urlencode(q))), None
    fields = dict(ep.form_fields)
    fields[param] = value
    return ep.method, ep.url, fields


def _send_param(ctx: ScanContext, ep: DiscoveredEndpoint, param: str, value: str):
    method, url, form = _with_param(ep, param, value)
    if method == "GET":
        return ctx.client.get(url)
    return ctx.client.request(method, url, form=form)


def _strip_fragment(value: str) -> str:
    p = urlparse(value)
    base = urlunparse(p._replace(fragment=""))
    return base


@register
class OpenRedirectCheck(Check):
    name = "open_redirect"
    bug_class = "redirect.open"
    risk = "active"
    description = "Open redirect via next/url/redirect-style parameters"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                if param.lower() not in REDIRECT_PARAMS and "redirect" not in param.lower() and "next" not in param.lower():
                    continue
                for payload in (EVIL, "//evil.ombh.invalid/redirect"):
                    resp = _send_param(ctx, ep, param, payload)
                    loc = resp.header("location")
                    if resp.status in (301, 302, 303, 307, 308) and "evil.ombh.invalid" in loc:
                        findings.append(
                            Finding(
                                title=f"Open redirect in parameter '{param}'",
                                bug_class=self.bug_class,
                                severity="medium",
                                url=ep.url,
                                method=ep.method,
                                parameter=param,
                                confidence="confirmed",
                                description=f"Parameter '{param}' with value {payload!r} returns a redirect to an attacker-controlled host.",
                                impact="Phishing and OAuth token theft; can be chained with SSRF/allowlist bypasses.",
                                remediation="Redirect only to relative paths or an allowlist of trusted hosts.",
                                cwe="CWE-601",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                evidence=[resp.evidence(f"payload: {payload}")],
                                tags=["open_redirect"],
                            )
                        )
                        break
                if findings and findings[-1].parameter == param and findings[-1].url == ep.url:
                    break
        return findings


class _CanaryHandler(BaseHTTPRequestHandler):
    hits: list[str] = []

    def do_GET(self) -> None:  # noqa: N802
        self.__class__.hits.append(self.path)
        body = b"ombh-ssrf-canary-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # silence
        return


@register
class SsrfCheck(Check):
    name = "ssrf"
    bug_class = "ssrf.server_side_request"
    risk = "active"
    description = "Server-side request forgery confirmed by an in-process canary listener"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        candidates = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                if param.lower() in SSRF_PARAMS:
                    candidates.append((ep, param))
        if not candidates:
            return findings
        handler_cls = type("_RunCanary", (_CanaryHandler,), {"hits": []})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for ep, param in candidates:
                token = secrets.token_hex(6)
                payload = f"http://127.0.0.1:{port}/{token}"
                resp = _send_param(ctx, ep, param, payload)
                time.sleep(0.15)
                if any(token in hit for hit in handler_cls.hits):
                    findings.append(
                        Finding(
                            title=f"Server-side request forgery in parameter '{param}'",
                            bug_class=self.bug_class,
                            severity="high",
                            url=ep.url,
                            method=ep.method,
                            parameter=param,
                            confidence="confirmed",
                            description=(
                                f"The server fetched attacker-supplied URL {payload!r} from '{param}'; "
                                f"the canary listener on 127.0.0.1:{port} received the request."
                            ),
                            impact="Access to internal services, cloud metadata credentials and internal network scanning.",
                            remediation="Allowlist outbound hosts and schemes, block private/link-local IP ranges after DNS resolution, disable redirects.",
                            cwe="CWE-918",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
                            evidence=[resp.evidence(f"canary payload: {payload}")],
                            tags=["ssrf"],
                        )
                    )
        finally:
            server.shutdown()
            server.server_close()
        return findings
