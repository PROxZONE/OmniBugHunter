"""Advanced active checks: LDAP injection, HTTP parameter pollution, SSI/ESI and Log4Shell."""

from __future__ import annotations

import html
import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from .. import payloads as payload_lib
from ..http import Response
from ..models import Finding
from .analysis import _view, token
from .base import Check, ScanContext, register
from .errors import new_error
from .insertion import Point, PointCheck, all_points, baseline, describe, point_finding, send
from .oob import listener_for


@register
class LdapInjectionCheck(PointCheck):
    name = "ldap"
    bug_class = "injection.ldap"
    risk = "active"
    description = "LDAP injection: directory errors, and wildcards or brackets that act as filter syntax"

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        base = baseline(ctx, point)
        if base.status == 0:
            return None
        for payload in payload_lib.get_payloads("ldap", limit=None if ctx.deep else 4):
            resp = send(ctx, point, payload)
            product, message = new_error("ldap", resp.body, base.body)
            if product:
                return self._finding(point, "error-based", f"Payload {describe(payload)} caused a directory error ({product}): {message[:300]}", [base.evidence("original value"), resp.evidence(f"payload: {payload}")])
        return self._syntax(ctx, point)

    def _syntax(self, ctx: ScanContext, point: Point) -> Finding | None:
        """In a filter, '*' and ')' have a meaning and their escaped forms '\\2a' and '\\29' do not."""
        rounds = []
        for _ in range(2):
            word = token("ld")
            plain = send(ctx, point, word)
            quoted = [send(ctx, point, word + escaped) for escaped in ("\\2a", "\\29")]
            if plain.status == 0 or any(_view(r, word + e, word) != _view(plain, word) for r, e in zip(quoted, ("\\2a", "\\29"))):
                return None
            wildcard, bracket = send(ctx, point, "*", fresh=True), send(ctx, point, word + ")")
            nothing = _view(plain, word)
            if _view(wildcard, "*") == nothing or _view(bracket, word + ")", word) == nothing or _view(bracket, word + ")", word) == _view(wildcard, "*"):
                return None
            rounds = [plain.evidence("made-up value"), quoted[0].evidence("escaped wildcard behaves like a made-up value"), wildcard.evidence("wildcard * returns entries"), bracket.evidence("a closing bracket breaks the filter")]
        return self._finding(point, "filter syntax", "The wildcard * returns entries and a closing bracket breaks the search, while the escaped forms \\2a and \\29 act like plain text. Only an LDAP filter behaves this way", rounds)

    def _finding(self, point: Point, kind: str, proof: str, evidence: list) -> Finding:
        return point_finding(
            point,
            title=f"LDAP injection ({kind})",
            bug_class=self.bug_class,
            severity="high",
            confidence="confirmed",
            description=f"{proof}.",
            impact="Authentication bypass and disclosure of directory entries such as users and groups.",
            remediation="Escape LDAP filter metacharacters and validate input against a strict allowlist.",
            cwe="CWE-90",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            evidence=evidence,
            tags=["ldap", "injection"],
        )


def _duplicate_url(url: str, param: str, first: str, second: str) -> str:
    split = urlsplit(url)
    pairs = [(k, first if k == param else v) for k, v in parse_qsl(split.query, keep_blank_values=True)]
    if not any(k == param for k, _ in pairs):
        pairs.append((param, first))
    pairs.append((param, second))
    return urlunsplit((split.scheme, split.netloc, split.path, urlencode(pairs, quote_via=quote), ""))


@register
class HppCheck(PointCheck):
    name = "hpp"
    bug_class = "injection.http_parameter_pollution"
    risk = "active"
    kinds = ("query",)
    methods = ("GET",)
    description = "HTTP parameter pollution: duplicate parameter changes server-side value selection"

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        first, second = token("h"), token("h")
        single = send(ctx, point, first)
        if single.status == 0 or first not in single.body:
            return None
        dup_url = _duplicate_url(single.url, point.name, first, second)
        resp = ctx.client.get(dup_url)
        # Links that repeat the current address would show both values, so those are ignored.
        body = resp.body.replace(urlsplit(dup_url).query, "").replace(html.escape(urlsplit(dup_url).query), "")
        last_wins = second in body and first not in body
        combined = re.search(re.escape(first) + r"[,; ]{0,2}" + re.escape(second), body) is not None
        if resp.status == 0 or not (last_wins or combined):
            return None
        return point_finding(
            point,
            title="HTTP parameter pollution",
            bug_class=self.bug_class,
            severity="low",
            confidence="likely",
            description=(
                f"Repeating '{point.name}' changed the value used by the server "
                f"({'last value wins' if last_wins else 'values concatenated'}); "
                "single-parameter filters can be bypassed by a second occurrence."
            ),
            impact="Input validation, WAF rules or authorization checks that read only one occurrence can be bypassed.",
            remediation="Reject duplicate parameters or parse into a single canonical value consistently across layers.",
            cwe="CWE-235",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            evidence=[single.evidence("single value"), resp.evidence(f"duplicated: {dup_url}")],
            tags=["hpp", "injection"],
        )


@register
class IncludeInjectionCheck(PointCheck):
    name = "ssi_esi"
    bug_class = "injection.ssi_esi"
    risk = "active"
    kinds = ("query", "form", "json", "path", "cookie")
    description = "Server-side includes (Apache, IIS, nginx) and edge-side includes (Varnish, Akamai, Fastly)"

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        a, b = token("s"), token("s")
        if a not in send(ctx, point, a).body:
            return None
        for label, payload, expected in (
            ("Server-side include", f'{a}<!--#echo var="DATE_GMT" -->{b}', rf"{a}[^<>&]*\d\d:\d\d[^<>&]*{b}"),
            ("Edge-side include", f"{a}<esi:vars>$(HTTP_HOST)</esi:vars>{b}", rf"{a}{re.escape(urlsplit(point.ep.url).netloc)}{b}"),
        ):
            resp = send(ctx, point, payload)
            if not re.search(expected, resp.body):
                continue
            return point_finding(
                point,
                title=f"{label} injection",
                bug_class=self.bug_class,
                severity="high",
                confidence="confirmed",
                description=f"The directive in {describe(payload)} was executed and replaced by its result.",
                impact="File disclosure, SSRF, theft of HttpOnly cookies and, with SSI exec enabled, command execution.",
                remediation="Encode '<' in output and switch off SSI/ESI processing for pages that contain user input.",
                cwe="CWE-97",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                evidence=[resp.evidence(f"payload: {payload}")],
                tags=["ssi", "injection"],
            )
        return None


@register
class Log4ShellCheck(Check):
    name = "log4shell"
    bug_class = "injection.log4shell"
    risk = "active"
    description = "Log4Shell (CVE-2021-44228): only confirmed by a DNS or HTTP callback to your own listener"

    HEADERS = ("User-Agent", "Referer", "X-Forwarded-For", "X-Api-Version", "Accept-Language", "Authorization")

    def run(self, ctx: ScanContext) -> list[Finding]:
        listener = listener_for(ctx)
        if listener is None or not ctx.guard.policy.oob.get("dns_port"):
            return []  # without a DNS listener the lookup cannot be observed
        sent: list[tuple[str, str, str, object, Response]] = []
        for header in self.HEADERS:
            ticket = listener.ticket("log4shell")
            value = "${jndi:dns://" + ticket.dns_name + "/a}"
            sent.append((ctx.base_url, "GET", header, ticket, ctx.client.get(ctx.base_url, headers={header: value})))
        for point in all_points(ctx, ("query", "form", "json")):
            ticket = listener.ticket("log4shell")
            sent.append((point.ep.url, point.ep.method, point.name, ticket, send(ctx, point, "${jndi:dns://" + ticket.dns_name + "/a}")))
        findings = []
        for url, method, where, ticket, resp in sent:
            hits = listener.wait(ticket, 0.2)
            if hits:
                findings.append(
                    Finding(
                        title=f"Log4Shell (CVE-2021-44228) through '{where}'",
                        bug_class=self.bug_class,
                        severity="critical",
                        url=url,
                        method=method,
                        parameter=where,
                        confidence="confirmed",
                        description=f"A JNDI lookup in '{where}' made the server contact the callback listener: {hits[0]}.",
                        impact="Remote code execution on the server through the Log4j library.",
                        remediation="Update Log4j to the latest 2.x release and check the host for signs of earlier compromise.",
                        cwe="CWE-917",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        evidence=[resp.evidence("JNDI lookup"), {"notes": hits[0]}],
                        tags=["log4shell", "rce", "cve-2021-44228", "kev"],
                    )
                )
        return findings
