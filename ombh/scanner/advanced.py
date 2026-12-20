"""Advanced active checks: LDAP injection and HTTP parameter pollution."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .. import payloads as payload_lib
from ..models import Finding
from .base import Check, DiscoveredEndpoint, ScanContext, register
from .scan_utils import collect_targets, query_params

LDAP_ERROR_SIGNATURES = (
    "invalid dn syntax",
    "ldap_search",
    "ldap_bind",
    "javax.naming",
    "bad search filter",
    "protocol error occurred",
    "ldap error",
    "ldaperror",
    "search filter invalid",
    "inappropriate matching",
    "unwilling to perform",
)


def _ldap_error(body: str) -> bool:
    low = body.lower()
    return any(sig in low for sig in LDAP_ERROR_SIGNATURES)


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


@register
class LdapInjectionCheck(Check):
    name = "ldap"
    bug_class = "injection.ldap"
    risk = "active"
    description = "Error-based LDAP injection in query/form parameters"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                baseline = _probe(ctx, ep, param, "ombh1")
                if baseline.status == 0 or _ldap_error(baseline.body):
                    continue
                for payload in payload_lib.get_payloads("ldap", limit=8):
                    resp = _probe(ctx, ep, param, payload)
                    if _ldap_error(resp.body):
                        findings.append(
                            Finding(
                                title=f"LDAP injection (error-based) in parameter '{param}'",
                                bug_class=self.bug_class,
                                severity="high",
                                url=ep.url,
                                method=ep.method,
                                parameter=param,
                                confidence="confirmed",
                                description=f"Payload {payload!r} triggered an LDAP directory error.",
                                impact="Authentication bypass and disclosure of directory entries such as users and groups.",
                                remediation="Escape LDAP filter metacharacters and validate input against a strict allowlist.",
                                cwe="CWE-90",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                                evidence=[baseline.evidence("baseline"), resp.evidence(f"payload: {payload}")],
                                tags=["ldap", "injection"],
                            )
                        )
                        break
        return findings


def _duplicate_url(url: str, param: str, first: str, second: str) -> str:
    parsed = urlparse(url)
    pairs = [(k, first if k == param else v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    if not any(k == param for k, _ in pairs):
        pairs.append((param, first))
    pairs.append((param, second))
    return urlunparse(parsed._replace(query=urlencode(pairs)))


@register
class HppCheck(Check):
    name = "hpp"
    bug_class = "injection.http_parameter_pollution"
    risk = "active"
    description = "HTTP parameter pollution: duplicate parameter changes server-side value selection"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method != "GET":
                continue
            for param in ep.params:
                first = "ombh-first"
                second = "ombh-second"
                single = _probe(ctx, ep, param, first)
                if single.status == 0 or first not in single.body:
                    continue
                dup_url = _duplicate_url(ep.url, param, first, second)
                resp = ctx.client.get(dup_url)
                if resp.status == 0:
                    continue
                last_wins = second in resp.body and first not in resp.body
                combined = any(
                    marker in resp.body
                    for marker in (f"{first},{second}", f"{first} {second}", f"{first}{second}")
                )
                if not (last_wins or combined):
                    continue
                findings.append(
                    Finding(
                        title=f"HTTP parameter pollution in parameter '{param}'",
                        bug_class=self.bug_class,
                        severity="low",
                        url=ep.url,
                        method=ep.method,
                        parameter=param,
                        confidence="likely",
                        description=(
                            f"Repeating '{param}' changed the value used by the server "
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
                )
        return findings
