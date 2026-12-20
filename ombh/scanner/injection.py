"""Injection detectors: SQLi (error + time), reflected XSS, SSTI, time-based command injection."""

from __future__ import annotations

import re

from .. import payloads as payload_lib
from ..models import Finding
from .base import Check, DiscoveredEndpoint, ScanContext, register
from .scan_utils import collect_targets, query_params

SQL_ERROR_SIGNATURES = [
    "sql syntax",
    "mysql",
    "mariadb",
    "sqlite",
    "unrecognized token",
    "near \"",
    "sqlstate",
    "pg_query",
    "postgresql",
    "ora-0",
    "oracle",
    "microsoft odbc",
    "sql server",
    "syntax error at or near",
    "quoted string not properly terminated",
    "unclosed quotation mark",
]

SQL_ERROR_PAYLOADS = payload_lib.get_payloads("sqli.error", limit=10)
SQL_TIME_PAYLOADS = [
    ("' AND SLEEP(3)-- -", 2.5, "MySQL"),
    ("'||pg_sleep(3)-- -", 2.5, "PostgreSQL"),
    ("'; WAITFOR DELAY '0:0:3'--", 2.5, "MSSQL"),
]
SSTI_PAYLOADS = payload_lib.get_payloads("ssti", limit=10)
SSTI_RESULT = "49"
XSS_PAYLOAD = payload_lib.get_payloads("xss", limit=1)[0]
XSS_MARKER = XSS_PAYLOAD
CMDI_PAYLOADS = payload_lib.get_payloads("cmdi", limit=5)
TIME_MARGIN = 2.2

DB_LABELS = {
    "mysql": "MySQL/MariaDB",
    "mariadb": "MariaDB",
    "sqlite": "SQLite",
    "unrecognized token": "SQLite",
    "near \"": "SQLite",
    "sqlstate": "SQL database",
    "pg_query": "PostgreSQL",
    "postgresql": "PostgreSQL",
    "syntax error at or near": "PostgreSQL",
    "ora-0": "Oracle",
    "oracle": "Oracle",
    "microsoft odbc": "MSSQL",
    "sql server": "MSSQL",
    "unclosed quotation mark": "MSSQL",
    "quoted string not properly terminated": "Oracle",
    "sql syntax": "MySQL/MariaDB",
}


def _send(ctx: ScanContext, ep: DiscoveredEndpoint, param: str, value: str, identity: str | None = None):
    if ep.method == "GET":
        base_q = query_params(ep.url)
        base_q[param] = value
        from urllib.parse import urlencode, urlparse, urlunparse

        parsed = urlparse(ep.url)
        url = urlunparse(parsed._replace(query=urlencode(base_q)))
        return ctx.client.get(url, identity=identity)
    fields = dict(ep.form_fields)
    fields[param] = value
    return ctx.client.request(ep.method, ep.url, form=fields, identity=identity)


def _detect_db_error(body: str) -> str:
    low = body.lower()
    for sig in SQL_ERROR_SIGNATURES:
        if sig in low:
            return DB_LABELS.get(sig, sig)
    return ""


def _baseline(ctx: ScanContext, ep: DiscoveredEndpoint, param: str, identity: str | None = None):
    return _send(ctx, ep, param, "ombh1", identity=identity)


def _time_payload_sleep(ep: DiscoveredEndpoint, param: str, value: str) -> str:
    """Return a payload value with the sleep included once."""
    return value


@register
class SqlInjectionCheck(Check):
    name = "sqli"
    bug_class = "injection.sql"
    risk = "active"
    description = "Error-based and time-based SQL injection on query/form parameters"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST", "PUT"):
                continue
            for param in ep.params:
                found = self._probe_param(ctx, ep, param)
                if found:
                    findings.append(found)
                    break
        return findings

    def _probe_param(self, ctx: ScanContext, ep: DiscoveredEndpoint, param: str) -> Finding | None:
        baseline = _baseline(ctx, ep, param)
        if baseline.status == 0:
            return None
        for payload in SQL_ERROR_PAYLOADS:
            resp = _send(ctx, ep, param, payload)
            db = _detect_db_error(resp.body)
            if not db and re.search(r"\bsyntax error\b", resp.body.lower()):
                db = "SQL database"
            if db and not _detect_db_error(baseline.body):
                quoted = parameter_in_response(resp.body, payload)
                return Finding(
                    title=f"SQL injection (error-based, {db}) in parameter '{param}'",
                    bug_class=self.bug_class,
                    severity="high",
                    url=ep.url,
                    method=ep.method,
                    parameter=param,
                    confidence="confirmed" if quoted or resp.status >= 500 else "likely",
                    description=(
                        f"Injecting {payload!r} into '{param}' triggered a {db} database error. "
                        "The parameter is concatenated into a SQL statement without parameterisation."
                    ),
                    impact="An attacker can read, modify or delete arbitrary database contents, and in some setups read files or execute commands.",
                    remediation="Use parameterised queries / prepared statements. Never build SQL with string concatenation.",
                    cwe="CWE-89",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    evidence=[baseline.evidence("baseline"), resp.evidence(f"payload: {payload}")],
                    tags=["sqli", "error-based"],
                )
        # time-based confirmation (skipped when error-based already fired)
        baseline_ms = max(baseline.elapsed_ms, 1.0)
        for payload, need_delay, dbname in SQL_TIME_PAYLOADS:
            resp = _send(ctx, ep, param, payload)
            if resp.status == 0:
                continue
            gained = (resp.elapsed_ms - baseline_ms) / 1000.0
            if gained >= need_delay and resp.elapsed_ms >= baseline_ms + TIME_MARGIN * 1000 / 1.0:
                # second confirmation to avoid a single slow response
                confirm = _send(ctx, ep, param, payload.replace("3", "2", 1))
                if confirm.status != 0 and (confirm.elapsed_ms - baseline_ms) / 1000.0 >= 1.3:
                    return Finding(
                        title=f"Blind SQL injection (time-based, {dbname}) in parameter '{param}'",
                        bug_class=self.bug_class,
                        severity="high",
                        url=ep.url,
                        method=ep.method,
                        parameter=param,
                        confidence="confirmed",
                        description=(
                            f"Payload {payload!r} in '{param}' delayed the response by "
                            f"{gained:.1f}s while the baseline took {baseline_ms:.0f}ms."
                        ),
                        impact="Blind SQL injection lets an attacker extract the full database through boolean/time inference.",
                        remediation="Use parameterised queries; validate and allowlist input types.",
                        cwe="CWE-89",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        evidence=[
                            baseline.evidence("baseline"),
                            resp.evidence(f"payload: {payload}"),
                            confirm.evidence("confirmation payload with 2s sleep"),
                        ],
                        tags=["sqli", "time-based"],
                    )
        return None


def parameter_in_response(body: str, payload: str) -> bool:
    return payload in body


@register
class XssCheck(Check):
    name = "xss"
    bug_class = "injection.reflected_xss"
    risk = "active"
    description = "Reflected cross-site scripting in query/form parameters"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            baseline = None
            for param in ep.params:
                baseline = baseline or _baseline(ctx, ep, param)
                resp = _send(ctx, ep, param, XSS_PAYLOAD)
                if XSS_MARKER in resp.body and XSS_MARKER not in (baseline.body or ""):
                    ctype = resp.header("content-type", "text/html")
                    if "html" not in ctype and "xml" not in ctype:
                        continue
                    findings.append(
                        Finding(
                            title=f"Reflected XSS in parameter '{param}'",
                            bug_class=self.bug_class,
                            severity="medium",
                            url=ep.url,
                            method=ep.method,
                            parameter=param,
                            confidence="confirmed",
                            description=(
                                f"Payload {XSS_PAYLOAD!r} is reflected verbatim in the {ctype} response of '{param}' "
                                "without HTML encoding."
                            ),
                            impact="An attacker can run JavaScript in a victim's session to steal tokens or perform actions.",
                            remediation="Context-aware output encoding (e.g. Jinja/React autoescape) and a strict CSP.",
                            cwe="CWE-79",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                            evidence=[resp.evidence(f"payload: {XSS_PAYLOAD}")],
                            tags=["xss", "reflected"],
                        )
                    )
                    break
        return findings


@register
class SstiCheck(Check):
    name = "ssti"
    bug_class = "injection.ssti"
    risk = "active"
    description = "Server-side template injection ({{7*7}}, ${7*7}, <%= 7*7 %>)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                baseline = _baseline(ctx, ep, param)
                if baseline.status == 0 or SSTI_RESULT in baseline.body:
                    continue
                for payload in SSTI_PAYLOADS:
                    resp = _send(ctx, ep, param, payload)
                    if SSTI_RESULT in resp.body and SSTI_RESULT not in baseline.body:
                        findings.append(
                            Finding(
                                title=f"Server-side template injection in parameter '{param}'",
                                bug_class=self.bug_class,
                                severity="high",
                                url=ep.url,
                                method=ep.method,
                                parameter=param,
                                confidence="confirmed",
                                description=f"Payload {payload!r} was evaluated server-side and rendered '49'.",
                                impact="Template injection commonly escalates to remote code execution on the server.",
                                remediation="Do not render user input as a template; use logic-less templates and escape data.",
                                cwe="CWE-1336",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                evidence=[baseline.evidence("baseline"), resp.evidence(f"payload: {payload}")],
                                tags=["ssti"],
                            )
                        )
                        break
        return findings


@register
class CommandInjectionCheck(Check):
    name = "cmdi"
    bug_class = "injection.command"
    risk = "active"
    description = "Time-based OS command injection"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for ep in collect_targets(ctx):
            if ep.method not in ("GET", "POST"):
                continue
            for param in ep.params:
                baseline = _baseline(ctx, ep, param)
                if baseline.status == 0:
                    continue
                baseline_ms = max(baseline.elapsed_ms, 1.0)
                for payload in CMDI_PAYLOADS:
                    resp = _send(ctx, ep, param, "127.0.0.1" + payload)
                    if resp.status == 0:
                        continue
                    gained = (resp.elapsed_ms - baseline_ms) / 1000.0
                    if gained >= 2.2:
                        findings.append(
                            Finding(
                                title=f"OS command injection (time-based) in parameter '{param}'",
                                bug_class=self.bug_class,
                                severity="critical",
                                url=ep.url,
                                method=ep.method,
                                parameter=param,
                                confidence="confirmed",
                                description=(
                                    f"Input {('127.0.0.1' + payload)!r} in '{param}' delayed the response by {gained:.1f}s "
                                    f"(baseline {baseline_ms:.0f}ms), indicating shell execution."
                                ),
                                impact="Remote code execution on the server host.",
                                remediation="Avoid shell=True; pass argument arrays; allowlist hostnames and IP addresses.",
                                cwe="CWE-78",
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                evidence=[baseline.evidence("baseline"), resp.evidence(f"payload: {'127.0.0.1' + payload}")],
                                tags=["rce", "cmdi"],
                            )
                        )
                        break
                if findings and findings[-1].parameter == param and findings[-1].url == ep.url:
                    break
        return findings
