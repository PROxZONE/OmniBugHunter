"""Language-aware checks: verbose stack traces, XSLT injection, insecure deserialization."""

from __future__ import annotations

import base64
import html
import re
from urllib.parse import urlencode, urlparse, urlunparse

from .. import payloads as payload_lib
from ..models import Finding
from .base import Check, DiscoveredEndpoint, ScanContext, register
from .scan_utils import collect_targets, query_params

STACK_TRACE_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "Python": (
        re.compile(r"Traceback \(most recent call last\)"),
        re.compile(r'File ".*", line \d+'),
        re.compile(r"\b(?:django|jinja2|werkzeug)\.\w*(?:Error|Exception)"),
    ),
    "PHP": (
        re.compile(r"Fatal error:.*on line \d+"),
        re.compile(r"Parse error:.*on line \d+"),
        re.compile(r"Warning:.*on line \d+"),
        re.compile(r"Uncaught \w+(?:Exception|Error) in .*:\d+"),
        re.compile(r"Stack trace:\s*#\d"),
    ),
    "Ruby": (
        re.compile(r"ActionController::\w+"),
        re.compile(r"\b(?:NoMethodError|NameError|ArgumentError)\b.*\("),
        re.compile(r"\.rb:\d+:in [`']"),
        re.compile(r"Rails\.root"),
    ),
    "ASP.NET": (
        re.compile(r"Server Error in '/' Application"),
        re.compile(r"System\.\w+(?:\.\w+)*Exception"),
        re.compile(r"\.aspx\.cs:line \d+"),
        re.compile(r"System\.Web\.HttpException"),
    ),
    "Classic ASP": (
        re.compile(r"Microsoft VBScript runtime error"),
        re.compile(r"Microsoft OLE DB Provider for"),
        re.compile(r"ADODB\.\w+ error"),
        re.compile(r"\bASP \d{4}\b"),
        re.compile(r"Active Server Pages error"),
        re.compile(r"error 'ASP 0\d+"),
    ),
    "Java": (
        re.compile(r"java\.lang\.\w+Exception"),
        re.compile(r"\bat [\w.$]+\([\w.]+\.java:\d+\)"),
        re.compile(r"org\.apache\.\w+\..*Exception"),
        re.compile(r"javax\.servlet\.\w+Exception"),
    ),
    "Node.js": (
        re.compile(r"\bReferenceError: .* is not defined"),
        re.compile(r"at Object\.<anonymous> \(.*:\d+:\d+\)"),
        re.compile(r"/node_modules/.*\.js:\d+"),
    ),
    "Go": (
        re.compile(r"goroutine \d+ \[(?:running|sleeping|chan receive|select)\]"),
        re.compile(r"runtime error: (?:invalid memory address|slice bounds out of range|index out of range|nil pointer dereference)"),
        re.compile(r"panic: .*(?:\n|\Z)"),
        re.compile(r"\.go:\d+(?: \+0x[0-9a-f]+)?"),
    ),
    "Perl": (
        re.compile(r"\bat [\w/.-]+\.p[lm] line \d+\.?"),
        re.compile(r"Can't locate .* in @INC"),
        re.compile(r"Use of uninitialized value .* at .* line \d+"),
        re.compile(r"(?:CGI::Carp|Mason::Exception|Template::Exception)"),
    ),
}
STACK_PROBES = ("'", '"', "{{7*7}}", "]")

XSLT_ERROR_SIGNATURES = (
    "xsltprocessor",
    "libxslt",
    "xalan",
    "saxon",
    "system.xml.xsl",
    "transformerconfigurationexception",
    "transformerfactory",
    "msxsl",
    "xslt error",
    "xsl error",
)
XSLT_EVAL_MARKER = "ombh49:49"

PHP_SERIAL_RE = re.compile(r'(?:^|[;=:,\s])(?:O:\d+:"[A-Za-z0-9_\\]+":\d+:\{|a:\d+:\{)')
RUBY_YAML_RE = re.compile(r"!ruby/object:[A-Za-z0-9_:]+")
PICKLE_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{16,}={0,2})")
MARSHAL_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])(BAh[A-Za-z0-9+/=]{4,})")
JAVA_SERIAL_RE = re.compile(r"(?<![A-Za-z0-9+/])(rO0AB[A-Za-z0-9+/=]{4,})")
DOTNET_SERIAL_RE = re.compile(r"(?<![A-Za-z0-9+/])(AAEAAAD/{3,}[A-Za-z0-9+/=]*)")
NODE_SERIAL_RE = re.compile(r"_\$\$ND_FUNC\$\$_")


def _probe(ctx: ScanContext, ep: DiscoveredEndpoint, param: str, value: str):
    if ep.method == "GET":
        q = query_params(ep.url)
        q[param] = value
        parsed = urlparse(ep.url)
        url = urlunparse(parsed._replace(query=urlencode(q)))
        return ctx.client.get(url)
    fields = dict(ep.form_fields)
    fields[param] = value
    return ctx.client.request(ep.method, ep.url, form=fields)


def _detect_language(body: str) -> str | None:
    for language, patterns in STACK_TRACE_PATTERNS.items():
        if any(p.search(body) for p in patterns):
            return language
    return None


@register
class StackTraceCheck(Check):
    name = "stack_traces"
    bug_class = "exposure.stack_trace"
    risk = "active"
    description = "Verbose framework stack traces disclosed (Python, PHP, Ruby, ASP.NET, Classic ASP, Java, Node.js)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                baseline = _probe(ctx, ep, param, "ombh1")
                if baseline.status == 0 or _detect_language(baseline.body):
                    continue
                for payload in STACK_PROBES:
                    resp = _probe(ctx, ep, param, payload)
                    language = _detect_language(resp.body)
                    if language is None:
                        continue
                    findings.append(
                        Finding(
                            title=f"Verbose {language} error/stack trace disclosed via parameter '{param}'",
                            bug_class=self.bug_class,
                            severity="medium",
                            url=ep.url,
                            method=ep.method,
                            parameter=param,
                            confidence="confirmed",
                            description=f"Malformed input {payload!r} produced a {language} stack trace containing framework internals.",
                            impact="Discloses file paths, framework versions, SQL fragments and code structure useful for targeted exploitation.",
                            remediation="Disable debug mode in production and return generic error pages with a correlation id.",
                            cwe="CWE-209",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                            evidence=[baseline.evidence("baseline"), resp.evidence(f"probe: {payload}")],
                            tags=["stack_trace", "info_disclosure", language.lower()],
                        )
                    )
                    break
        return findings


@register
class XsltInjectionCheck(Check):
    name = "xslt"
    bug_class = "injection.xslt"
    risk = "active"
    description = "XSLT injection: attacker-controlled stylesheet causes evaluation or parser errors"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                for payload in payload_lib.get_payloads("xslt", limit=5):
                    resp = _probe(ctx, ep, param, payload)
                    if resp.status == 0:
                        continue
                    evaluated = XSLT_EVAL_MARKER in resp.body
                    cleaned = html.unescape(resp.body).replace(payload, "").lower()
                    error = any(sig in cleaned for sig in XSLT_ERROR_SIGNATURES)
                    if not (evaluated or error):
                        continue
                    findings.append(
                        Finding(
                            title=f"XSLT injection in parameter '{param}'",
                            bug_class=self.bug_class,
                            severity="high",
                            url=ep.url,
                            method=ep.method,
                            parameter=param,
                            confidence="confirmed",
                            description=(
                                "Injected XSLT stylesheet was evaluated (arithmetic result reflected)"
                                if evaluated
                                else "Injected XSLT stylesheet triggered a parser/transformer error"
                            ),
                            impact="File disclosure, SSRF, XXE or remote code execution depending on the XSLT processor.",
                            remediation="Disable user-supplied stylesheets, restrict document()/extension functions and run the processor sandboxed.",
                            cwe="CWE-91",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                            evidence=[resp.evidence(f"xslt payload: {payload[:80]}")],
                            tags=["xslt", "injection", "xml"],
                        )
                    )
                    break
        return findings


def _is_pickle_token(token: str) -> bool:
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
    except Exception:
        return False
    return len(raw) >= 2 and raw[0] == 0x80 and raw[1] in (2, 3, 4, 5)


def _is_marshal_token(token: str) -> bool:
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
    except Exception:
        return False
    return raw.startswith(b"\x04\x08")


def _is_java_token(token: str) -> bool:
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
    except Exception:
        return False
    return raw.startswith(b"\xac\xed\x00\x05")


def _is_dotnet_token(token: str) -> bool:
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
    except Exception:
        return False
    return raw.startswith(b"\x00\x01\x00\x00\x00\xff\xff\xff\xff")


def _deser_markers(text: str) -> set[str]:
    found: set[str] = set()
    if PHP_SERIAL_RE.search(text):
        found.add("PHP serialize()")
    if RUBY_YAML_RE.search(text):
        found.add("Ruby YAML")
    if NODE_SERIAL_RE.search(text):
        found.add("Node.js node-serialize")
    for token in MARSHAL_B64_RE.findall(text):
        if _is_marshal_token(token):
            found.add("Ruby Marshal")
            break
    for token in PICKLE_B64_RE.findall(text):
        if _is_pickle_token(token):
            found.add("Python pickle")
            break
    for token in JAVA_SERIAL_RE.findall(text):
        if _is_java_token(token):
            found.add("Java serialized")
            break
    for token in DOTNET_SERIAL_RE.findall(text):
        if _is_dotnet_token(token):
            found.add(".NET BinaryFormatter")
            break
    return found


@register
class DeserializationCheck(Check):
    name = "deserialization"
    bug_class = "deserialization.untrusted"
    risk = "safe"
    description = "Serialized objects exposed in cookies or responses (PHP, Python pickle, Ruby Marshal/YAML, Java, .NET, Node.js)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        urls = [ctx.base_url] + [p for p in ctx.discovery.pages[:10] if p != ctx.base_url]
        seen: set[tuple[str, str]] = set()
        for url in urls[:10]:
            resp = ctx.client.get(url)
            if resp.status == 0:
                continue
            cookie_text = resp.headers.get("set-cookie", "")
            for where, text in (("Set-Cookie header", cookie_text), ("response body", resp.body[:20000])):
                for fmt in sorted(_deser_markers(text)):
                    key = (url, fmt)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        Finding(
                            title=f"Serialized {fmt} object exposed in {where}",
                            bug_class=self.bug_class,
                            severity="high",
                            url=url,
                            confidence="likely",
                            description=(
                                f"A {fmt} serialized object is returned to the client. If it is round-tripped back "
                                "into an unsafe deserializer, an attacker can craft a malicious object."
                            ),
                            impact="Remote code execution, authentication bypass or object injection when the serialized data is trusted.",
                            remediation="Do not expose serialized objects client-side; use server-side sessions or signed, non-serializing tokens.",
                            cwe="CWE-502",
                            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            evidence=[resp.evidence(where)],
                            tags=["deserialization", fmt.lower()],
                        )
                    )
        return findings
