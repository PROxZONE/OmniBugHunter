"""Browser-side checks: DOM XSS, JSONP, secrets and source maps in scripts, outdated libraries, integrity and WebSockets."""

from __future__ import annotations

import base64
import json
import os
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .. import intel
from ..intel.advisories import Advisories
from ..http import Response
from ..models import Finding
from ..term import shorten
from .analysis import token
from .base import Check, ScanContext, register
from .insertion import Point, PointCheck, send
from .versions import in_range


def scripts(ctx: ScanContext) -> list[tuple[str, str]]:
    """(address, text) of every script file and inline script that was found."""
    return [*ctx.discovery.script_bodies.items(), *ctx.discovery.inline_scripts]


# --- DOM XSS -----------------------------------------------------------------

_SOURCE = r"(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|baseURI|referrer)|window\.name|(?:window|document|self|top)\.location(?:\.\w+)?|URLSearchParams\([^)]*\)|event\.data|\be\.data|\bevt\.data)"
_SINK = re.compile(
    r"(?:\.(?:innerHTML|outerHTML|srcdoc)\s*\+?=(?!=)|document\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\([^,]+,|"
    r"\beval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*(?!function|\(|[A-Za-z_$][\w$.]*\s*(?:,|=>))|"
    r"\$\([^)]*\)\.(?:html|append|prepend|before|after|replaceWith)\s*\(|\.dangerouslySetInnerHTML|(?:window\.|document\.)?location(?:\.href)?\s*=(?!=)|location\.(?:assign|replace)\s*\()"
)
_SANITISED = re.compile(r"DOMPurify|sanitize|escapeHtml|encodeURIComponent|textContent|createTextNode|parseInt|Number\(", re.I)


def _statements(code: str) -> list[str]:
    """Split JavaScript at ; and line ends, but not inside text or brackets of a call."""
    out, start, quote, i = [], 0, "", 0
    while i < len(code):
        char = code[i]
        if quote:
            if char == "\\":
                i += 1
            elif char == quote or (char == "\n" and quote != "`"):
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char in ";\n{}":
            out.append(code[start:i])
            start = i + 1
        i += 1
    return out + [code[start:]]


def dom_flows(code: str) -> list[tuple[str, str]]:
    """(sink statement, source) pairs: a browser-controlled value reaches a dangerous call, directly or through a variable."""
    tainted: dict[str, str] = {}
    flows = []
    for raw in _statements(code[:400_000]):
        line = raw.strip()
        if len(line) > 4000:
            line = line[:4000]
        if not line or line.startswith(("//", "*")):
            continue
        source = re.search(_SOURCE, line)
        carried = next((v for v in tainted if re.search(rf"(?<![\w$.]){re.escape(v)}(?![\w$])", line)), None)
        sink = _SINK.search(line)
        if sink and not _SANITISED.search(line):
            rest = line[sink.end():]
            origin = re.search(_SOURCE, rest)
            via = next((v for v in tainted if re.search(rf"(?<![\w$.]){re.escape(v)}(?![\w$])", rest)), None)
            redirect = "location" in sink.group() and "=" in sink.group()
            if (origin or via) and not (redirect and origin and re.fullmatch(r"\s*(?:window\.|document\.)?location(?:\.(?:href|pathname|origin))?\s*", rest)):
                flows.append((line[:240], origin.group() if origin else tainted[via]))  # type: ignore[index]
        assigned = re.match(r"(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*=(?!=)", line)
        if assigned and (source or carried) and not _SANITISED.search(line):
            tainted[assigned.group(1)] = source.group() if source else tainted[carried]  # type: ignore[index]
    return flows


@register
class DomXssCheck(Check):
    name = "dom_xss"
    bug_class = "injection.dom_xss"
    risk = "safe"
    order = 40
    description = "DOM XSS: follows values from the address bar, referrer or messages into dangerous JavaScript calls (code reading, no browser)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: dict[str, Finding] = {}
        for url, code in scripts(ctx):
            for statement, source in dom_flows(code):
                key = re.sub(r"\s+", "", statement)[:120]
                if key in findings:
                    continue
                findings[key] = Finding(
                    title=f"Possible DOM XSS: {source} reaches {shorten(statement, 60)}",
                    bug_class=self.bug_class,
                    severity="medium",
                    url=url,
                    parameter=f"{source} -> {key[:60]}",
                    confidence="likely",
                    description=f"The script writes a value from {source} into the page or runs it as code without cleaning it: {statement}",
                    impact="A crafted link can run JavaScript in a visitor's session. This kind of attack never reaches the server logs.",
                    remediation="Use textContent instead of innerHTML, avoid eval, and clean HTML with DOMPurify. Confirm in a browser before reporting.",
                    cwe="CWE-79",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    evidence=[{"notes": statement}],
                    tags=["xss", "dom"],
                )
        return list(findings.values())[:25]


# --- JSONP -------------------------------------------------------------------------


@register
class JsonpCheck(PointCheck):
    name = "jsonp"
    bug_class = "injection.jsonp"
    risk = "active"
    kinds = ("query",)
    methods = ("GET",)
    description = "JSONP: other websites can read the answer through a script tag, or choose the code it runs"

    def wants(self, ctx: ScanContext, point: Point) -> bool:
        return ctx.deep or re.search(r"callback|jsonp|^cb$|^func", point.name, re.I) is not None

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings = super().run(ctx)
        known = {f.url for f in findings}
        # JSON answers often accept a callback that no page mentions.
        for resp in ctx.map(lambda r: self._hidden(ctx, r), [r for r in ctx.discovery.responses if "json" in r.content_type and "?" not in r.url][:15]):
            if resp and resp.url.split("?")[0] not in known:
                findings.append(resp)
        return findings

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        name = token("cb")
        resp = send(ctx, point, name)
        return self._judge(resp, name, point.name, lambda v: send(ctx, point, v))

    def _hidden(self, ctx: ScanContext, resp: Response) -> Finding | None:
        for parameter in ("callback", "jsonp", "cb"):
            name = token("cb")
            answer = ctx.client.get(resp.url, params={parameter: name})
            finding = self._judge(answer, name, parameter, lambda v, p=parameter: ctx.client.get(resp.url, params={p: v}))
            if finding:
                return finding
        return None

    def _judge(self, resp: Response, name: str, parameter: str, ask) -> Finding | None:  # noqa: ANN001
        if not re.match(rf"\s*(?:/\*\*/)?\s*(?:typeof {name} === 'function' && )?{name}\(", resp.body) or "html" in resp.content_type:
            return None
        code = f"alert({name});{name}"
        free = ask(code).body.lstrip().removeprefix("/**/").startswith(code)
        private = re.search(r'"[^"]*(?:email|user|name|token|phone|address|balance|session)[^"]*"\s*:', resp.body, re.I)
        return Finding(
            title=f"JSONP answer at {urlsplit(resp.url).path} can be read by any website",
            bug_class=self.bug_class,
            severity="medium" if private or free else "low",
            url=resp.url.split("?")[0],
            parameter=parameter,
            confidence="confirmed",
            description="The answer is wrapped in a function chosen by the caller, so other websites can read it with a script tag." + (" The function name is not checked, so it can also hold any code (useful to bypass a CSP)." if free else ""),
            impact="Data of a logged-in visitor can leak to other websites.",
            remediation="Remove JSONP and use CORS with a strict list of origins. If it must stay, allow only letters, digits and dots in the callback.",
            cwe="CWE-346",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
            evidence=[resp.evidence(f"{parameter}={name}")],
            tags=["jsonp"],
        )


# --- secrets ---------------------------------------------------------------------------

SECRET_RULES: tuple[tuple[str, str, str, str], ...] = (
    ("Amazon Web Services access key", "high", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", ""),
    ("AWS secret key", "critical", r"(?i)aws.{0,20}secret.{0,20}[\"'=:\s]([A-Za-z0-9/+=]{40})\b", ""),
    ("Google API key", "low", r"\bAIza[0-9A-Za-z_\-]{35}\b", "Often public on purpose; check that it is limited by referrer and API."),
    ("Google OAuth client secret", "high", r"\bGOCSPX-[A-Za-z0-9_\-]{28}\b", ""),
    ("GitHub token", "critical", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b", ""),
    ("GitLab token", "critical", r"\bglpat-[A-Za-z0-9_\-]{20,}\b", ""),
    ("Slack token", "critical", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", ""),
    ("Slack webhook", "medium", r"https://hooks\.slack\.com/services/T\w+/B\w+/\w{20,}", ""),
    ("Stripe secret key", "critical", r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b", ""),
    ("SendGrid key", "critical", r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{40,}\b", ""),
    ("Mailgun key", "high", r"\bkey-[0-9a-f]{32}\b", ""),
    ("Twilio key", "high", r"\bSK[0-9a-f]{32}\b", ""),
    ("npm token", "critical", r"\bnpm_[A-Za-z0-9]{36}\b", ""),
    ("OpenAI-style key", "critical", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{40,}\b", ""),
    ("Anthropic key", "critical", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b", ""),
    ("Hugging Face token", "high", r"\bhf_[A-Za-z0-9]{30,}\b", ""),
    ("Azure storage key", "critical", r"AccountKey=[A-Za-z0-9+/]{80,}={0,2}", ""),
    ("Private key", "critical", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----", ""),
    ("Database address with password", "critical", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|mssql)://[^\s:/\"'<>]+:[^\s@/\"'<>]{3,}@[^\s\"'<>]+", ""),
    ("Hard-coded password or secret", "medium", r"""(?i)["']?(?:db_?password|passwd|password|client_?secret|api_?secret|secret_?key|private_?key|access_?token)["']?\s*[:=]\s*["']([^"'\s<>{}$]{8,120})["']""", "Generic pattern; check by hand."),
)
_PLACEHOLDER = re.compile(r"your|example|changeme|placeholder|xxxx|\*\*\*|<|\{\{|process\.env|password|passwd|required|enter |invalid|undefined|null|true|false|test", re.I)


def _entropy_ok(value: str) -> bool:
    return len(set(value)) >= 6 and re.search(r"\d", value) is not None


def find_secrets(text: str) -> list[tuple[str, str, str, str]]:
    """(kind, severity, masked value, remark). The full value is never kept."""
    out = {}
    for kind, severity, pattern, remark in SECRET_RULES:
        for match in re.finditer(pattern, text):
            value = match.group(match.lastindex or 0)
            if kind.startswith("Hard-coded") and (_PLACEHOLDER.search(value) or not _entropy_ok(value)):
                continue
            if re.search(r"EXAMPLE|example\.(?:com|org)|localhost", value):
                continue
            masked = value[:6] + "…" + f" ({len(value)} characters)"
            out[(kind, masked)] = (kind, severity, masked, remark)
    return list(out.values())[:20]


@register
class ScriptSecretsCheck(Check):
    name = "secrets"
    bug_class = "exposure.secret"
    risk = "safe"
    order = 40
    description = "Keys, tokens and passwords left in scripts, pages and API answers (values are masked in the report)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: dict[tuple[str, str], Finding] = {}
        texts = [*ctx.discovery.script_bodies.items(), *[(r.url, r.body) for r in ctx.discovery.responses if r.ok]]
        for url, text in texts:
            for kind, severity, masked, remark in find_secrets(text):
                findings.setdefault(
                    (kind, masked),
                    Finding(
                        title=f"{kind} visible to every visitor",
                        bug_class=self.bug_class,
                        severity=severity,
                        url=url,
                        parameter=masked,
                        confidence="likely",
                        description=f"{url} contains a value that looks like: {kind}. Shown masked: {masked}. {remark}".strip(),
                        impact="Whoever reads the page can use the key. It was not used or tested by the scanner.",
                        remediation="Revoke the key, keep secrets on the server only, and check the access log of the service.",
                        cwe="CWE-798",
                        evidence=[{"notes": f"{kind}: {masked}"}],
                        tags=["secret"],
                    ),
                )
        return list(findings.values())


@register
class SourceMapCheck(Check):
    name = "source_maps"
    bug_class = "exposure.source_map"
    risk = "safe"
    order = 40
    description = "Source maps that give away the original front-end code, scanned for secrets as well"

    def run(self, ctx: ScanContext) -> list[Finding]:
        return [f for f in ctx.map(lambda item: self._probe(ctx, *item), list(ctx.discovery.script_bodies.items())[:30]) if f]

    def _probe(self, ctx: ScanContext, url: str, text: str) -> Finding | None:
        named = re.search(r"//[#@]\s*sourceMappingURL=(\S+)\s*$", text[-600:])
        target = named.group(1) if named else urlsplit(url).path.rsplit("/", 1)[-1] + ".map"
        if target.startswith("data:"):
            try:
                data = json.loads(base64.b64decode(target.split(",", 1)[1]))
            except ValueError:
                return None
            where, evidence = url, {"notes": "inline source map"}
        else:
            where = urljoin(url, target)
            if ctx.client.origin(where) != ctx.client.origin(ctx.base_url):
                return None
            resp = ctx.client.get(where)
            data, evidence = (resp.json if resp.ok else None), resp.evidence(body=resp.body[:200])
        if not isinstance(data, dict) or not data.get("mappings") or not data.get("sourcesContent"):
            return None
        own = [s for s in data.get("sources") or [] if isinstance(s, str) and "node_modules" not in s and "webpack/" not in s]
        secrets = find_secrets("\n".join(str(c) for c in data["sourcesContent"] if c))
        note = " Possible secrets inside: " + ", ".join(sorted({k for k, *_ in secrets})) + "." if secrets else ""
        return Finding(
            title=f"Source map exposes original code ({len(own)} files)",
            bug_class=self.bug_class,
            severity="medium" if secrets else "low",
            url=where,
            confidence="confirmed",
            description=f"The source map contains the original source of {len(own)} files, for example {', '.join(own[:5]) or 'library code only'}.{note}",
            impact="Attackers can read comments, internal addresses and unfinished features instead of minified code.",
            remediation="Do not publish .map files, or serve them only to your own network.",
            cwe="CWE-540",
            evidence=[evidence],
            tags=["source_map"],
        )


# --- outdated libraries ---------------------------------------------------------------------


_VERSION = r"[0-9][0-9.a-z_\-]+"
# Libraries that are the same thing in retire.js and in npm. Other names could belong to somebody else.
_NPM_NAMES = {
    "angularjs": "angular", "backbone.js": "backbone", "mustache.js": "mustache", "DOMPurify": "dompurify", "moment.js": "moment", "underscore.js": "underscore", "tinyMCE": "tinymce", "jquery.datatables": "datatables.net", "nextjs": "next",
    "pdf.js": "pdfjs-dist", "threejs": "three", "highlightjs": "highlight.js", "ckeditor": "ckeditor4", "jquery.terminal": "jquery.terminal",
}
_SAME_NAME = {
    "jquery", "jquery-migrate", "jquery-validation", "jquery-ui", "knockout", "@angular/core", "handlebars", "plupload", "react", "react-dom", "bootstrap", "bootstrap-select", "vue", "svelte", "axios", "markdown-it", "jszip", "chart.js",
    "highcharts", "select2", "blueimp-file-upload", "lodash", "ua-parser-js", "mathjax", "marked", "echarts", "video.js", "quill", "swiper", "protobufjs", "es-toolkit", "gsap", "preact",
}


@register
class VulnerableComponentsCheck(Check):
    name = "vulnerable_js"
    bug_class = "component.vulnerable_library"
    risk = "safe"
    order = 40
    description = "Known vulnerable JavaScript libraries (retire.js data: jQuery, Angular, Bootstrap, lodash, DOMPurify and more)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        rules = intel.load("retirejs").get("libraries", {})
        found: dict[tuple[str, str], str] = {}
        addresses = {u: ctx.discovery.script_bodies.get(u, "") for u in [*ctx.discovery.scripts, *_foreign_scripts(ctx)]}
        for url, text in addresses.items():
            for name, rule in rules.items():
                version = self._detect(rule.get("extractors") or {}, url, text)
                if version:
                    found.setdefault((name, version), url)
        findings = []
        for (name, version), url in found.items():
            ctx.discovery.technologies.setdefault(name, version)
            hits = [v for v in rules[name].get("vulnerabilities") or [] if in_range(version, v.get("atOrAbove"), v.get("below"))]
            hits += self._published(name, version, {c for v in hits for c in (v.get("identifiers") or {}).get("CVE", [])})
            if not hits:
                continue
            order = ["low", "medium", "high", "critical"]
            worst = max((v.get("severity", "medium") for v in hits), key=lambda s: order.index(s) if s in order else 1)
            ids = sorted({c for v in hits for c in (v.get("identifiers") or {}).get("CVE", [])})
            notes = [(v.get("identifiers") or {}).get("summary", "") for v in hits]
            findings.append(
                Finding(
                    title=f"Outdated {name} {version} with {len(hits)} known problem(s)",
                    bug_class=self.bug_class,
                    severity=worst if worst in order else "medium",
                    url=url,
                    parameter=f"{name}@{version}",
                    confidence="likely",
                    description=f"{name} {version} is affected by: " + "; ".join(n for n in notes[:6] if n) + (f". CVEs: {', '.join(ids[:12])}." if ids else "."),
                    impact="Whether an attacker can use it depends on how the site calls the library.",
                    remediation=f"Update {name} to the newest version.",
                    cwe="CWE-1395",
                    evidence=[{"notes": f"{name} {version} at {url}"}],
                    tags=["component", *[i.lower() for i in ids[:12]]],
                )
            )
        return findings

    @staticmethod
    def _published(name: str, version: str, listed: set[str]) -> list[dict]:
        """Problems from the advisory database (ombh intel update --advisories) that retire.js does not list."""
        package = _NPM_NAMES.get(name, name if name in _SAME_NAME else "")
        if not package:
            return []
        with Advisories() as data:
            return [{"severity": h.severity, "identifiers": {"CVE": [h.cve] if h.cve else [], "summary": h.title}} for h in data.check("npm", package, version) if not h.malicious and (h.cve or h.id) not in listed]

    @staticmethod
    def _detect(extractors: dict, url: str, text: str) -> str:
        path = urlsplit(url).path
        for kind, subject in (("filename", path.rsplit("/", 1)[-1]), ("uri", path), ("filecontent", text)):
            for pattern in extractors.get(kind) or []:
                try:
                    match = re.search(pattern.replace("§§version§§", _VERSION), subject)
                except re.error:
                    continue
                if match and match.groups():
                    return re.sub(r"[.-](?:min|slim|prod|umd|bundle|js)\b.*$", "", match.group(1)).rstrip(".-")
        return ""


def _foreign_scripts(ctx: ScanContext) -> list[str]:
    return [src for _, src, _ in _tags(ctx) if ctx.client.origin(src) != ctx.client.origin(ctx.base_url)]


# --- integrity and mixed content ------------------------------------------------------------------


class _Resources(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.items: list[tuple[str, dict[str, str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k: v or "" for k, v in attrs}
        if (tag in ("script", "iframe", "form") and (values.get("src") or values.get("action"))) or (tag == "link" and "stylesheet" in values.get("rel", "") and values.get("href")):
            self.items.append((tag, values))


def _tags(ctx: ScanContext) -> list[tuple[str, str, dict[str, str]]]:
    """(page, resource address, attributes) for scripts, frames, styles and form targets."""
    cached = ctx.extra.get("resource_tags")
    if cached is None:
        cached = []
        for resp in ctx.discovery.responses:
            if "html" not in resp.content_type:
                continue
            parser = _Resources()
            try:
                parser.feed(resp.body)
            except (AssertionError, ValueError):
                continue
            for tag, values in parser.items:
                address = values.get("src") or values.get("href") or values.get("action") or ""
                cached.append((resp.url, urljoin(resp.url, address), {**values, "tag": tag}))
        ctx.extra["resource_tags"] = cached
    return cached


@register
class ResourceIntegrityCheck(Check):
    name = "resource_integrity"
    bug_class = "misconfig.resource_integrity"
    risk = "safe"
    order = 40
    description = "Scripts from other servers without a fingerprint (SRI), content loaded over plain HTTP, and scripts from hosts that no longer exist"

    def run(self, ctx: ScanContext) -> list[Finding]:
        foreign: dict[str, str] = {}
        plain: dict[str, str] = {}
        for page, address, attrs in _tags(ctx):
            parts = urlsplit(address)
            if page.startswith("https://") and parts.scheme == "http":
                plain.setdefault(address, page)
            other = parts.scheme in ("http", "https") and parts.hostname and parts.hostname != urlsplit(page).hostname
            if attrs["tag"] in ("script", "link") and other and not attrs.get("integrity"):
                foreign.setdefault(f"{parts.scheme}://{parts.netloc}", page)
        findings = []
        if foreign:
            hosts = sorted(foreign)
            findings.append(self._finding("Third-party scripts without integrity check", "low", foreign[hosts[0]], "misconfig.missing_sri", f"Scripts or styles come from other servers without an integrity fingerprint: {', '.join(hosts[:15])}.", "If one of those servers is hacked, its script runs in your visitors' browsers.", "Add integrity and crossorigin attributes, or host the files yourself.", "CWE-353", hosts[0]))
        if plain:
            first = next(iter(plain))
            findings.append(self._finding("Secure page loads content over plain HTTP", "medium", plain[first], "misconfig.mixed_content", f"HTTPS pages use http:// addresses: {', '.join(list(plain)[:10])}.", "Somebody on the network path can change that content or read submitted forms.", "Load everything over HTTPS and set upgrade-insecure-requests in the CSP.", "CWE-319", first))
        return findings

    def _finding(self, title: str, severity: str, url: str, bug_class: str, text: str, impact: str, fix: str, cwe: str, parameter: str) -> Finding:
        return Finding(title=title, bug_class=bug_class, severity=severity, url=url, parameter=parameter, confidence="confirmed", description=text, impact=impact, remediation=fix, cwe=cwe, evidence=[{"notes": text}], tags=["supply_chain"])


# --- WebSockets ----------------------------------------------------------------------------------------


@register
class WebSocketOriginCheck(Check):
    name = "websocket_origin"
    bug_class = "csrf.websocket_hijacking"
    risk = "active"
    order = 40
    description = "Cross-site WebSocket hijacking: the handshake is accepted from a foreign origin"

    def run(self, ctx: ScanContext) -> list[Finding]:
        origin = ctx.client.origin(ctx.base_url)
        host = urlsplit(origin).netloc
        urls = {urljoin(origin + "/", re.sub(r"^ws", "http", u)) for u in ctx.recipe.get("websocket") or []}
        for _, code in scripts(ctx):
            for raw in re.findall(r"new\s+WebSocket\(\s*[\"'`]([^\"'`]+)[\"'`]", code):
                address = re.sub(r"^ws", "http", re.sub(r"\$\{[^}]*(?:host|origin)[^}]*\}", host, raw))
                urls.add(urljoin(origin + "/", address))
            if re.search(r"\bio\(|socket\.io", code):
                urls.add(f"{origin}/socket.io/?EIO=4&transport=websocket")
        findings = []
        for url in sorted(urls)[:10]:
            if ctx.client.origin(url) != origin:
                continue
            headers = {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(), "Origin": "https://evil.ombh.invalid"}
            identity = next(iter(ctx.guard.policy.identities), None)
            resp = ctx.client.get(url, headers=headers, identity=identity, timeout=5)
            if resp.status != 101:
                continue
            cookie = any(k.lower() == "cookie" for k in ctx.guard.identity_headers(identity)) if identity else False
            findings.append(
                Finding(
                    title=f"WebSocket {urlsplit(url).path} accepts connections from foreign websites",
                    bug_class=self.bug_class,
                    severity="high" if cookie else "medium",
                    url=url,
                    parameter="Origin",
                    confidence="confirmed" if cookie else "likely",
                    description="The WebSocket handshake with Origin https://evil.ombh.invalid was accepted." + ("" if cookie else " Whether data leaks depends on cookies being used for login; check this with your own account."),
                    impact="A malicious site can open the socket as the logged-in visitor, read messages and send commands.",
                    remediation="Check the Origin header in the handshake and require a token in the first message.",
                    cwe="CWE-1385",
                    evidence=[resp.evidence("handshake with a foreign origin")],
                    tags=["websocket", "csrf"],
                )
            )
        return findings
