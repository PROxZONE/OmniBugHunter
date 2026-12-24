"""Language-aware checks: verbose stack traces, XSLT injection, insecure deserialization."""

from __future__ import annotations

import base64
import html
import re
from urllib.parse import unquote

from .. import payloads as payload_lib
from ..http import Response
from ..models import Finding
from .analysis import _view, time_oracle, token
from .base import Check, ScanContext, register
from .errors import new_error
from .insertion import Point, PointCheck, baseline, describe, point_finding, send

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


def _detect_language(body: str) -> str | None:
    for language, patterns in STACK_TRACE_PATTERNS.items():
        if any(p.search(body) for p in patterns):
            return language
    return None


@register
class StackTraceCheck(PointCheck):
    name = "stack_traces"
    bug_class = "exposure.stack_trace"
    risk = "active"
    description = "Verbose framework stack traces disclosed (Python, PHP, Ruby, ASP.NET, Classic ASP, Java, Node.js, Go, Perl)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        # One leaking error page per address is enough for the report.
        unique: dict[str, Finding] = {}
        for finding in super().run(ctx):
            unique.setdefault(finding.url, finding)
        return list(unique.values())

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        base = baseline(ctx, point)
        if base.status == 0 or _detect_language(base.body):
            return None
        for payload in STACK_PROBES:
            resp = send(ctx, point, payload)
            language = _detect_language(_without(resp.body, payload))
            if language is None:
                continue
            return point_finding(
                point,
                title=f"Verbose {language} error/stack trace disclosed",
                bug_class=self.bug_class,
                severity="medium",
                confidence="confirmed",
                description=f"Malformed input {payload!r} produced a {language} stack trace containing framework internals.",
                impact="Discloses file paths, framework versions, SQL fragments and code structure useful for targeted exploitation.",
                remediation="Disable debug mode in production and return generic error pages with a correlation id.",
                cwe="CWE-209",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                evidence=[base.evidence("original value"), resp.evidence(f"probe: {payload}")],
                tags=["stack_trace", "info_disclosure", language.lower()],
            )
        return None


def _without(body: str, payload: str) -> str:
    return html.unescape(body).replace(payload, "")


@register
class XsltInjectionCheck(PointCheck):
    name = "xslt"
    bug_class = "injection.xslt"
    risk = "active"
    description = "XSLT injection: attacker-controlled stylesheet causes evaluation or parser errors"

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        base = baseline(ctx, point)
        for payload in payload_lib.get_payloads("xslt", limit=None if ctx.deep else 2):
            resp = send(ctx, point, payload)
            if resp.status == 0:
                continue
            evaluated = XSLT_EVAL_MARKER in resp.body
            cleaned = _without(resp.body, payload).lower()
            error = any(sig in cleaned and sig not in base.body.lower() for sig in XSLT_ERROR_SIGNATURES)
            if not (evaluated or error):
                continue
            return point_finding(
                point,
                title="XSLT injection",
                bug_class=self.bug_class,
                severity="high",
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
        return None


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
    for found_text in MARSHAL_B64_RE.findall(text):
        if _is_marshal_token(found_text):
            found.add("Ruby Marshal")
            break
    for found_text in PICKLE_B64_RE.findall(text):
        if _is_pickle_token(found_text):
            found.add("Python pickle")
            break
    for found_text in JAVA_SERIAL_RE.findall(text):
        if _is_java_token(found_text):
            found.add("Java serialized")
            break
    for found_text in DOTNET_SERIAL_RE.findall(text):
        if _is_dotnet_token(found_text):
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
        crawled = {r.url: r for r in ctx.discovery.responses}
        urls = [ctx.base_url] + [p for p in ctx.discovery.pages[:40] if p != ctx.base_url] + list(crawled)
        seen: set[tuple[str, str]] = set()
        for url in dict.fromkeys(urls[:80]):
            resp = crawled.get(url) or ctx.client.get(url)
            if resp.status == 0:
                continue
            cookie_text = unquote("; ".join(resp.set_cookies))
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


_OBJECT_NAMES = re.compile(r"obj|state|session|data|pickle|serial|yaml|yml|config|payload|token|remember|profile|cart|prefs|settings|import|dump", re.I)


def _pickle(program: str, form: str) -> str:
    """A pickle in protocol 0 as raw text, base64 or url-safe base64."""
    raw = program.encode()
    return {"raw": program, "base64": base64.b64encode(raw).decode(), "urlsafe": base64.urlsafe_b64encode(raw).decode()}[form]


@register
class UnsafeDeserializationCheck(PointCheck):
    name = "unsafe_deserialization"
    bug_class = "deserialization.confirmed"
    risk = "active"
    description = "Unsafe deserialization of request values: Python pickle and YAML (proved with a harmless pause), and parser errors of PHP, Java, Ruby and .NET"

    def wants(self, ctx: ScanContext, point: Point) -> bool:
        return not ctx.quick or bool(_OBJECT_NAMES.search(point.name)) or bool(_deser_markers(point.value)) or re.fullmatch(r"[A-Za-z0-9+/_-]{16,}={0,2}", point.value) is not None

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        base = baseline(ctx, point)
        if base.status == 0:
            return None
        if ctx.guard.allows("time_based") and not ctx.quick:
            tests = [(f"Python pickle ({form})", lambda d, form=form: _pickle(f"ctime\nsleep\n(I{d}\ntR.", form)) for form in ("raw", "base64")]
            tests.append(("Python YAML", lambda d: f"!!python/object/apply:time.sleep [{d}]"))
            for label, payload in tests:
                verdict = time_oracle(ctx, point, payload)
                if verdict:
                    return self._finding(point, label, f"An object that calls sleep() was executed: {verdict.detail}", verdict.true_value, verdict.evidence(), True)
        return self._accepts(ctx, point) or self._errors(ctx, point, base)

    def _accepts(self, ctx: ScanContext, point: Point) -> Finding | None:
        """Without delays: a valid object is accepted and a cut-off one is refused, like random text."""
        for form in ("raw", "base64"):
            rounds = []
            for _ in range(2):
                word = token("de")
                good, cut, junk = _pickle(f"V{word}\n.", form), _pickle(f"V{word}\n", form), _pickle(word, form)
                near = _pickle(f"V{word}\n,", form)  # same shape as the good one, but not a pickle
                sent = (good, cut, junk, near)
                answers = [send(ctx, point, v) for v in sent]
                views = [_view(r, v, f"V{word}", word) for r, v in zip(answers, sent)]
                if 0 in [r.status for r in answers] or views[0] == views[1] or not views[1] == views[2] == views[3]:
                    break
                rounds.append(answers)
            if len(rounds) == 2:
                return self._finding(point, f"Python pickle ({form})", "A complete pickled text is accepted while the same text without its last byte is refused", good, [rounds[0][0].evidence("complete object"), rounds[0][1].evidence("last byte removed")], False)
        return None

    def _errors(self, ctx: ScanContext, point: Point, base: Response) -> Finding | None:
        for payload in ('O:8:"stdClass":1:{s:1:"a"', "rO0ABXNyAA==", "BAhvOg==", "AAEAAAD/////AQAAAA==", "!!ombh/unknown:tag [1", "gASVBQ=="):
            resp = send(ctx, point, payload)
            product, message = new_error("deserialization", resp.body, base.body)
            if product:
                return self._finding(point, product, f"A broken object caused a deserializer error: {message[:250]}", payload, [base.evidence("original value"), resp.evidence(f"payload: {payload}")], False)
        return None

    def _finding(self, point: Point, label: str, proof: str, payload: str, evidence: list, sure: bool) -> Finding:
        return point_finding(
            point,
            title=f"Unsafe deserialization ({label})",
            bug_class=self.bug_class,
            severity="critical" if sure else "high",
            confidence="confirmed" if sure else "likely",
            description=f"{proof}. The value of {point.label} is turned into an object. Payload: {describe(payload)}.",
            impact="Remote code execution: an attacker can send an object that runs commands while it is loaded.",
            remediation="Use a data-only format such as JSON. For YAML use safe_load. Sign values that must travel through the client.",
            cwe="CWE-502",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if sure else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            evidence=evidence,
            tags=["deserialization", "rce"],
        )
