"""Passive checks: security headers, CSP quality, cookie flags, CORS, exposed sensitive files, tech banners."""

from __future__ import annotations

import re
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlparse, urlsplit

from .. import payloads as payload_lib
from ..http import Response
from ..models import Finding
from .analysis import not_found
from .base import Check, ScanContext, register
from .scan_utils import full_url

SECURITY_HEADERS = {
    "content-security-policy": ("medium", "CWE-693", "Missing Content-Security-Policy header"),
    "x-content-type-options": ("low", "CWE-693", "Missing X-Content-Type-Options: nosniff"),
    "referrer-policy": ("low", "CWE-200", "Missing Referrer-Policy header"),
    "permissions-policy": ("low", "CWE-693", "Missing Permissions-Policy header"),
}

_PRODUCT_NAMES = ("apache", "nginx", "iis", "tomcat", "jetty", "litespeed", "caddy", "gunicorn", "uvicorn", "werkzeug", "express", "weblogic", "websphere", "jboss", "wildfly", "openresty", "lighttpd", "kestrel", "python", "php", "asp.net", "coldfusion", "tengine", "cherokee", "node")

_ENV = r"(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S"
# path, title, severity, CWE, pattern that only the real file contains
EXPOSED_PATHS = [
    ("/.git/HEAD", "Git repository metadata exposed", "high", "CWE-527", r"\Aref: refs/|\A[0-9a-f]{40}\s*\Z"),
    ("/.env", "Environment file exposed", "critical", "CWE-538", _ENV),
    ("/.env.local", "Environment file exposed", "critical", "CWE-538", _ENV),
    ("/.env.production", "Environment file exposed", "critical", "CWE-538", _ENV),
    ("/config.json", "Configuration file exposed", "high", "CWE-538", r'(?i)"[^"]*(?:password|secret|api_?key|private|database|connection)[^"]*"\s*:'),
    ("/swagger.json", "Swagger/OpenAPI document exposed", "info", "CWE-200", r'"swagger"\s*:|"openapi"\s*:'),
    ("/openapi.json", "OpenAPI document exposed", "info", "CWE-200", r'"openapi"\s*:|"swagger"\s*:'),
    ("/server-status", "Server status page exposed", "medium", "CWE-200", r"(?i)Apache Server Status|Server uptime:|Total accesses:"),
    ("/actuator/env", "Spring Boot actuator env endpoint exposed", "critical", "CWE-200", r'"propertySources"|"activeProfiles"'),
    ("/phpinfo.php", "phpinfo() exposed", "medium", "CWE-200", r"(?i)<title>phpinfo\(\)|PHP Version </td>|PHP Version \d"),
    ("/web.config", "ASP.NET web.config exposed", "high", "CWE-538", r"(?i)<configuration[\s>]"),
    ("/Trace.axd", "ASP.NET trace handler exposed", "medium", "CWE-200", r"(?i)requests to this application"),
    ("/elmah.axd", "ELMAH error log exposed", "high", "CWE-200", r"(?i)error log for"),
    ("/global.asax", "ASP.NET global.asax source exposed", "medium", "CWE-538", r"(?i)<%@ application"),
    ("/default.asp.bak", "Classic ASP backup source exposed", "high", "CWE-538", r"<%"),
    ("/index.asp~", "Classic ASP editor backup exposed", "high", "CWE-538", r"<%"),
    ("/composer.json", "PHP composer manifest exposed", "low", "CWE-538", r'"require"\s*:'),
    ("/Gemfile", "Ruby Bundler manifest exposed", "low", "CWE-538", r"(?m)^\s*source ['\"]https?://"),
    ("/requirements.txt", "Python requirements file exposed", "low", "CWE-538", r"(?m)^[A-Za-z0-9_.\-\[\]]+\s*==\s*\d"),
]


@register
class SecurityHeadersCheck(Check):
    name = "headers"
    bug_class = "misconfig.security_headers"
    risk = "safe"
    order = 10
    description = "Missing or weak security headers on the entry page (CSP, HSTS, framing, MIME sniffing, banners)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        resp = ctx.client.get(ctx.base_url, follow_redirects=True)
        if resp.status == 0:
            return []
        findings: list[Finding] = []
        is_https = resp.url.startswith("https://")
        checks = dict(SECURITY_HEADERS)
        if is_https:
            checks["strict-transport-security"] = ("medium", "CWE-319", "Missing HSTS header on HTTPS")
        for header, (severity, cwe, title) in checks.items():
            if not resp.header(header):
                findings.append(self._finding(ctx, resp, header, title, severity, cwe))
        xfo = resp.header("x-frame-options")
        csp = resp.header("content-security-policy")
        if not xfo and "frame-ancestors" not in csp:
            findings.append(self._finding(ctx, resp, "x-frame-options", "Clickjacking: no X-Frame-Options or frame-ancestors", "medium", "CWE-1021"))
        findings += self._weak_values(resp, csp, is_https)
        server = resp.header("server")
        if re.search(r"\d", server) or any(name in server.lower() for name in _PRODUCT_NAMES):
            findings.append(
                Finding(
                    title="Server banner discloses technology/version",
                    bug_class="misconfig.server_banner",
                    severity="info",
                    url=resp.url,
                    parameter="Server",
                    confidence="confirmed",
                    description=f"Response header Server: {server}",
                    remediation="Suppress version details in the Server header.",
                    cwe="CWE-200",
                    evidence=[resp.evidence()],
                )
            )
        for tech_header, label in (
            ("x-powered-by", "X-Powered-By"),
            ("x-aspnet-version", "X-AspNet-Version"),
            ("x-aspnetmvc-version", "X-AspNetMvc-Version"),
            ("x-runtime", "X-Runtime"),
            ("x-generator", "X-Generator"),
        ):
            value = resp.header(tech_header)
            if value:
                findings.append(
                    Finding(
                        title=f"{label} header discloses technology",
                        bug_class="misconfig.tech_banner",
                        severity="info",
                        url=resp.url,
                        parameter=label,
                        confidence="confirmed",
                        description=f"Response header {label}: {value}",
                        remediation=f"Disable the {label} header in production.",
                        cwe="CWE-200",
                        evidence=[resp.evidence()],
                    )
                )
        return findings

    @staticmethod
    def _weak_values(resp: Response, csp: str, is_https: bool) -> list[Finding]:
        problems: list[tuple[str, str, str]] = []
        if csp:
            rules = {parts[0].lower(): parts[1:] for parts in (d.split() for d in csp.split(";")) if parts}
            scripts = rules.get("script-src-elem") or rules.get("script-src") or rules.get("default-src")
            if scripts is None:
                problems.append(("content-security-policy", "The policy has no script-src or default-src, so scripts from anywhere may run.", "medium"))
            else:
                strict = any(s.startswith(("'nonce-", "'sha")) for s in scripts)
                if "'unsafe-inline'" in scripts and not strict:
                    problems.append(("content-security-policy", "script-src allows 'unsafe-inline', so injected inline scripts still run.", "medium"))
                if not strict and any(s in ("*", "http:", "https:", "data:", "blob:") for s in scripts):
                    problems.append(("content-security-policy", "script-src allows whole schemes or every host.", "medium"))
            if "object-src" not in rules and "default-src" not in rules:
                problems.append(("content-security-policy", "object-src is not limited, so plug-in content may be used to bypass the policy.", "low"))
            if "base-uri" not in rules:
                problems.append(("content-security-policy", "base-uri is not set; an injected <base> tag can redirect relative script addresses.", "info"))
        hsts = resp.header("strict-transport-security")
        if is_https and hsts:
            age = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            if not age or int(age.group(1)) < 15552000:
                problems.append(("strict-transport-security", f"HSTS lifetime is shorter than 180 days ({hsts}).", "low"))
        return [
            Finding(
                title=f"Weak {header} header: {text.split(',')[0].rstrip('.')}",
                bug_class="misconfig.weak_header",
                severity=severity,
                url=resp.url,
                parameter=f"{header}#{i}",
                confidence="confirmed",
                description=text,
                impact="The browser protection this header should give is only partial.",
                remediation="Use a strict policy: nonces or hashes for scripts, object-src 'none', base-uri 'none', and HSTS of at least one year.",
                cwe="CWE-693",
                evidence=[resp.evidence()],
                tags=["headers"],
            )
            for i, (header, text, severity) in enumerate(problems)
        ]

    @staticmethod
    def _finding(ctx: ScanContext, resp, header: str, title: str, severity: str, cwe: str) -> Finding:
        return Finding(
            title=title,
            bug_class="misconfig.missing_header",
            severity=severity,
            url=resp.url,
            parameter=header,
            confidence="confirmed",
            description=f"Response from {resp.url} does not include the {header} header.",
            impact="Weakens browser-side defenses (XSS, clickjacking, MIME sniffing).",
            remediation=f"Add the {header} response header at the edge or application layer.",
            cwe=cwe,
            evidence=[resp.evidence()],
        )


# --- cookies -----------------------------------------------------------------


def parse_cookie(raw: str) -> tuple[str, str, dict[str, str]]:
    """(name, value, attributes with lower-case names) of one Set-Cookie header."""
    first, *rest = raw.split(";")
    name, _, value = first.partition("=")
    attrs = {}
    for part in rest:
        key, _, content = part.partition("=")
        attrs[key.strip().lower()] = content.strip()
    return name.strip(), value.strip(), attrs


def _is_deletion(value: str, attrs: dict[str, str]) -> bool:
    if attrs.get("max-age", "").lstrip("-").isdigit():
        return int(attrs["max-age"]) <= 0
    try:
        return "expires" in attrs and parsedate_to_datetime(attrs["expires"]).timestamp() < time.time()
    except (TypeError, ValueError, OverflowError):
        return False


_SESSION_NAME = re.compile(r"sess|auth|token|sid\b|sid$|remember|jwt|login|identity|\.aspx|asp\.net|csrf_access", re.I)

# Plain CSRF double-submit cookies (XSRF-TOKEN, csrftoken, _csrf, csrf-token, ...)
# are read by front-end JS on purpose, so they can't be HttpOnly; that's the
# correct, standard pattern, not a missing-flag bug. Deliberately does not match
# csrf_access(_token), which _SESSION_NAME lists separately (e.g. Flask-JWT's
# CSRF-protection-for-JWT cookie) and which is meant to be a real session value.
_CSRF_DOUBLE_SUBMIT_NAME = re.compile(r"(?:^|[-_])(?:xsrf|csrf)(?:[-_]token)?$", re.I)


@register
class CookieFlagsCheck(Check):
    name = "cookies"
    bug_class = "misconfig.cookie_flags"
    risk = "safe"
    order = 95  # by now the whole scan's Set-Cookie headers have been seen
    description = "Cookies without Secure, HttpOnly or SameSite, on every answer seen during the scan"

    def run(self, ctx: ScanContext) -> list[Finding]:
        responses: list[Response] = [ctx.client.get(ctx.base_url)]
        for name in ctx.guard.policy.identities:
            responses.append(ctx.client.get(ctx.base_url, identity=name))
        login = ctx.recipe.get("login") or (ctx.recipe.get("session") or {}).get("login")
        if login:
            responses.append(ctx.client.post_json(full_url(ctx, login["url"]), login.get("json") or {}))
        findings: dict[tuple[str, str, str], Finding] = {}
        for resp in [*responses, *ctx.extra.get("cookie_responses", {}).values()]:
            for raw in resp.set_cookies:
                name, value, attrs = parse_cookie(raw)
                key = (name, attrs.get("path", ""), attrs.get("domain", ""))
                if name and key not in findings and not _is_deletion(value, attrs):
                    finding = self._inspect(resp, name, attrs)
                    if finding:
                        findings[key] = finding
        return list(findings.values())

    def _inspect(self, resp: Response, name: str, attrs: dict[str, str]) -> Finding | None:
        session = _SESSION_NAME.search(name) is not None
        is_csrf_double_submit = _CSRF_DOUBLE_SUBMIT_NAME.search(name) is not None
        https = resp.url.startswith("https://")
        same_site = attrs.get("samesite", "").lower()
        missing, cwe = [], ""
        if https and "secure" not in attrs:
            missing.append("Secure")
            cwe = "CWE-614"
        if "httponly" not in attrs and session and not is_csrf_double_submit:
            missing.append("HttpOnly")
            cwe = cwe or "CWE-1004"
        if "samesite" not in attrs or (same_site == "none" and "secure" not in attrs):
            missing.append("SameSite")
            cwe = cwe or "CWE-1275"
        if not missing:
            return None
        serious = "HttpOnly" in missing or ("Secure" in missing and session)
        return Finding(
            title=f"Cookie '{name}' missing flags: {', '.join(missing)}",
            bug_class=self.bug_class,
            severity="medium" if serious else "low",
            url=resp.url,
            method=resp.method,
            parameter=name,
            confidence="confirmed",
            description=f"Set-Cookie omits {', '.join(missing)}.",
            impact="Cookies can be stolen via XSS or sent over insecure channels / cross-site requests.",
            remediation="Set HttpOnly, Secure and SameSite=Lax or Strict on session cookies.",
            cwe=cwe,
            evidence=[resp.evidence()],
        )


# --- CORS ----------------------------------------------------------------------


@register
class CorsCheck(Check):
    name = "cors"
    bug_class = "misconfig.cors"
    risk = "safe"
    order = 20
    description = "CORS rules that let other websites read answers: reflected origins, look-alike names and the null origin"

    def run(self, ctx: ScanContext) -> list[Finding]:
        host = urlparse(ctx.base_url).hostname or ""
        origins = payload_lib.get_payloads("cors.origins", limit=4)
        if host:
            origins += [f"https://{host}.evil.ombh.invalid", f"https://evil.ombh.invalid.{host}", f"https://evil{host}"]
        urls = list(dict.fromkeys([ctx.base_url, *ctx.discovery.pages[:10], *[e.url for e in ctx.discovery.endpoints if e.method == "GET"][:20]]))
        urls = urls[: 8 if ctx.quick else 25]
        # Rules that only accept look-alike names stay silent for other origins, so a few pages get every variant.
        return ctx.flat_map(lambda i: self._probe(ctx, urls[i], origins, i < 5), range(len(urls)))

    def _probe(self, ctx: ScanContext, url: str, origins: list[str], thorough: bool) -> list[Finding]:
        identity = next(iter(ctx.guard.policy.identities), None)
        for origin in origins:
            resp = ctx.client.get(url, headers={"Origin": origin}, identity=identity)
            allowed = resp.header("access-control-allow-origin")
            credentials = resp.header("access-control-allow-credentials").lower() == "true"
            if not allowed and not thorough:
                return []
            if allowed != origin:
                continue  # a fixed value or "*"; browsers never send credentials to "*"
            return [
                Finding(
                    title="CORS misconfiguration: arbitrary origin allowed" + (" with credentials" if credentials else ""),
                    bug_class=self.bug_class,
                    severity="high" if credentials else "low",
                    url=url,
                    parameter="Origin",
                    confidence="confirmed",
                    description=(
                        f"The server trusts the foreign origin {origin}: Access-Control-Allow-Origin: {allowed}, "
                        f"Access-Control-Allow-Credentials: {'true' if credentials else '(absent)'}."
                    ),
                    impact="A malicious site can read authenticated responses from the application." if credentials else "Other websites can read this answer, but only as an anonymous visitor.",
                    remediation="Use a strict allowlist of trusted origins; never reflect Origin with credentials.",
                    cwe="CWE-942",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N" if credentials else "",
                    evidence=[resp.evidence(f"Origin: {origin}")],
                )
            ]
        return []


# --- exposed files ----------------------------------------------------------------


@register
class ExposedFilesCheck(Check):
    name = "exposed_files"
    bug_class = "exposure.sensitive_file"
    risk = "safe"
    order = 20
    description = "Sensitive files reachable without authentication (.git, .env, actuator, swagger), compared with the site's own 'not found' page"

    def run(self, ctx: ScanContext) -> list[Finding]:
        origin = ctx.client.origin(ctx.base_url)
        return [f for f in ctx.map(lambda entry: self._probe(ctx, origin, *entry), EXPOSED_PATHS) if f]

    def _probe(self, ctx: ScanContext, origin: str, path: str, title: str, severity: str, cwe: str, pattern: str) -> Finding | None:
        url = urljoin(origin + "/", path.lstrip("/"))
        resp = ctx.client.get(url)
        if resp.status != 200 or not re.search(pattern, resp.body):
            return None
        html_page = "html" in resp.header("content-type") and "phpinfo" not in path and ".axd" not in path and "status" not in path
        if html_page or not_found(ctx).is_missing(resp):
            return None
        if severity == "info":
            return Finding(
                title=title,
                bug_class="exposure.api_docs",
                severity="info",
                url=url,
                confidence="confirmed",
                description=f"{path} is publicly reachable and describes the API surface.",
                remediation="Restrict API documentation to authenticated users in production.",
                cwe=cwe,
                evidence=[resp.evidence()],
            )
        effective = severity
        if path.startswith("/.env") or "actuator" in path:
            effective = "critical" if re.search(r"password|secret|key|token", resp.body, re.I) else "medium"
        return Finding(
            title=title,
            bug_class=self.bug_class,
            severity=effective,
            url=url,
            confidence="confirmed",
            description=f"{path} returned HTTP 200 with sensitive content.",
            impact="Secrets, source code or internal configuration can be read by anyone.",
            remediation="Block the path at the reverse proxy and rotate any exposed secrets.",
            cwe=cwe,
            evidence=[resp.evidence(body=_mask_values(resp.body) if urlsplit(url).path.startswith("/.env") else None)],
        )


def _mask_values(text: str) -> str:
    """Keep names and hide values, so the report does not become a second leak."""
    return re.sub(r"(?m)^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*)(\S).*$", r"\1\2***", text)
