"""Passive checks: security headers, cookie flags, CORS, exposed sensitive files, tech banners."""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

from .. import payloads as payload_lib
from ..models import Finding
from .base import Check, ScanContext, register

SECURITY_HEADERS = {
    "content-security-policy": ("medium", "CWE-693", "Missing Content-Security-Policy header"),
    "x-content-type-options": ("low", "CWE-693", "Missing X-Content-Type-Options: nosniff"),
    "referrer-policy": ("low", "CWE-200", "Missing Referrer-Policy header"),
    "permissions-policy": ("low", "CWE-693", "Missing Permissions-Policy header"),
}

EXPOSED_PATHS = [
    ("/.git/HEAD", "Git repository metadata exposed", "high", "CWE-527", "ref: "),
    ("/.env", "Environment file exposed", "critical", "CWE-538", "="),
    ("/.env.local", "Environment file exposed", "critical", "CWE-538", "="),
    ("/config.json", "Configuration file exposed", "high", "CWE-538", "{"),
    ("/swagger.json", "Swagger/OpenAPI document exposed", "info", "CWE-200", "swagger"),
    ("/openapi.json", "OpenAPI document exposed", "info", "CWE-200", "openapi"),
    ("/server-status", "Server status page exposed", "medium", "CWE-200", "server"),
    ("/actuator/env", "Spring Boot actuator env endpoint exposed", "critical", "CWE-200", "propert"),
    ("/phpinfo.php", "phpinfo() exposed", "medium", "CWE-200", "php version"),
    ("/web.config", "ASP.NET web.config exposed", "high", "CWE-538", "<configuration"),
    ("/Trace.axd", "ASP.NET trace handler exposed", "medium", "CWE-200", "requests to this application"),
    ("/elmah.axd", "ELMAH error log exposed", "high", "CWE-200", "error log for"),
    ("/global.asax", "ASP.NET global.asax source exposed", "medium", "CWE-538", "<%@ application"),
    ("/default.asp.bak", "Classic ASP backup source exposed", "high", "CWE-538", "<%"),
    ("/index.asp~", "Classic ASP editor backup exposed", "high", "CWE-538", "<%"),
    ("/composer.json", "PHP composer manifest exposed", "low", "CWE-538", '"require"'),
    ("/Gemfile", "Ruby Bundler manifest exposed", "low", "CWE-538", "source "),
    ("/requirements.txt", "Python requirements file exposed", "low", "CWE-538", "=="),
]


@register
class SecurityHeadersCheck(Check):
    name = "headers"
    bug_class = "misconfig.security_headers"
    risk = "safe"
    description = "Missing security headers on the entry page"

    def run(self, ctx: ScanContext) -> list[Finding]:
        resp = ctx.client.get(ctx.base_url)
        if resp.status == 0:
            return []
        findings: list[Finding] = []
        is_https = ctx.base_url.startswith("https://")
        checks = dict(SECURITY_HEADERS)
        if is_https:
            checks["strict-transport-security"] = ("medium", "CWE-319", "Missing HSTS header on HTTPS")
        for header, (severity, cwe, title) in checks.items():
            if header in ("content-security-policy", "permissions-policy"):
                if not resp.header(header):
                    findings.append(self._finding(ctx, resp, header, title, severity, cwe))
            elif not resp.header(header):
                findings.append(self._finding(ctx, resp, header, title, severity, cwe))
        xfo = resp.header("x-frame-options")
        csp = resp.header("content-security-policy")
        if not xfo and "frame-ancestors" not in csp:
            findings.append(self._finding(ctx, resp, "x-frame-options", "Clickjacking: no X-Frame-Options or frame-ancestors", "medium", "CWE-1021"))
        server = resp.header("server")
        if server:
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


@register
class CookieFlagsCheck(Check):
    name = "cookies"
    bug_class = "misconfig.cookie_flags"
    risk = "safe"
    description = "Session cookie missing Secure / HttpOnly / SameSite flags"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        resp = ctx.client.get(ctx.base_url)
        self._inspect(ctx, resp, findings)
        for name in ctx.guard.policy.identities:
            r = ctx.client.get(ctx.base_url, identity=name)
            self._inspect(ctx, r, findings)
        login = ctx.recipe.get("login") or (ctx.recipe.get("session") or {}).get("login")
        if login:
            url = login["url"]
            if not url.startswith("http"):
                url = ctx.client.origin(ctx.base_url) + (url if url.startswith("/") else "/" + url)
            r = ctx.client.post_json(url, login.get("json") or {})
            self._inspect(ctx, r, findings)
        return findings

    def _inspect(self, ctx: ScanContext, resp, findings: list[Finding]) -> None:
        raw = resp.headers.get("set-cookie", "")
        if not raw:
            return
        for cookie in raw.split(","):
            parts = [p.strip() for p in cookie.split(";")]
            if not parts or "=" not in parts[0]:
                continue
            attrs = {p.split("=")[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "") for p in parts[1:]}
            missing = []
            if ctx.base_url.startswith("https://") and "secure" not in attrs:
                missing.append("Secure")
            name_l = parts[0].split("=", 1)[0].lower()
            if "httponly" not in attrs and any(k in name_l for k in ("sess", "auth", "token", "sid", "remember")):
                missing.append("HttpOnly")
            if "samesite" not in attrs:
                missing.append("SameSite")
            if not missing:
                continue
            findings.append(
                Finding(
                    title=f"Cookie '{parts[0].split('=', 1)[0]}' missing flags: {', '.join(missing)}",
                    bug_class=self.bug_class,
                    severity="medium" if "HttpOnly" in missing else "low",
                    url=resp.url,
                    parameter=parts[0].split("=", 1)[0],
                    confidence="confirmed",
                    description=f"Set-Cookie omits {', '.join(missing)}.",
                    impact="Cookies can be stolen via XSS or sent over insecure channels / cross-site requests.",
                    remediation="Set HttpOnly, Secure and SameSite=Lax or Strict on session cookies.",
                    cwe="CWE-1004",
                    evidence=[resp.evidence()],
                )
            )


@register
class CorsCheck(Check):
    name = "cors"
    bug_class = "misconfig.cors"
    risk = "safe"
    description = "CORS reflects arbitrary origins with credentials"

    def run(self, ctx: ScanContext) -> list[Finding]:
        host = urlparse(ctx.base_url).hostname or ""
        origins = payload_lib.get_payloads("cors.origins", limit=4)
        if host:
            origins += [f"https://{host}.evil.ombh.invalid", f"https://evil.ombh.invalid.{host}"]
        urls = [ctx.base_url] + [p for p in ctx.discovery.pages[:10] if p != ctx.base_url]
        findings = []
        for url in urls[:8]:
            for origin in origins:
                resp = ctx.client.get(url, headers={"Origin": origin})
                acao = resp.header("access-control-allow-origin")
                acac = resp.header("access-control-allow-credentials")
                reflected = acao == origin
                wildcard = acao == "*"
                if not reflected and not wildcard:
                    continue
                if wildcard and acac.lower() != "true":
                    continue
                findings.append(
                    Finding(
                        title="CORS misconfiguration: arbitrary origin allowed with credentials",
                        bug_class=self.bug_class,
                        severity="high" if acac.lower() == "true" else "medium",
                        url=url,
                        parameter="Origin",
                        confidence="confirmed",
                        description=(
                            f"Response reflected/trusted Origin {origin} with "
                            f"Access-Control-Allow-Origin: {acao} and "
                            f"Access-Control-Allow-Credentials: {acac or '(absent)'}."
                        ),
                        impact="A malicious site can read authenticated responses from the application.",
                        remediation="Use a strict allowlist of trusted origins; never reflect Origin with credentials.",
                        cwe="CWE-942",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
                        evidence=[resp.evidence()],
                    )
                )
                break
        return findings


@register
class ExposedFilesCheck(Check):
    name = "exposed_files"
    bug_class = "exposure.sensitive_file"
    risk = "safe"
    description = "Sensitive files reachable without authentication (.git, .env, actuator, swagger)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        origin = ctx.client.origin(ctx.base_url)
        findings = []
        for path, title, severity, cwe, marker in EXPOSED_PATHS:
            url = urljoin(origin + "/", path.lstrip("/"))
            try:
                resp = ctx.client.get(url)
            except Exception:
                continue
            if resp.status == 200 and marker.lower() in resp.body.lower() and "html" not in resp.header("content-type"):
                if path.endswith(".json") and severity == "info":
                    findings.append(
                        Finding(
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
                    )
                    continue
                effective = severity
                if path.startswith("/.env") or "actuator" in path:
                    effective = "critical" if any(
                        s in resp.body.lower() for s in ("password", "secret", "key", "token")
                    ) else "medium"
                findings.append(
                    Finding(
                        title=title,
                        bug_class=self.bug_class,
                        severity=effective,
                        url=url,
                        confidence="confirmed",
                        description=f"{path} returned HTTP 200 with sensitive content.",
                        impact="Secrets, source code or internal configuration can be read by anyone.",
                        remediation="Block the path at the reverse proxy and rotate any exposed secrets.",
                        cwe=cwe,
                        evidence=[resp.evidence()],
                    )
                )
        return findings
