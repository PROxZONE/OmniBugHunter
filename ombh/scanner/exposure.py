"""Personal data and password exposure in answers, with values masked and an early stop for disclosure programs."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Iterator
from urllib.parse import urlsplit

from ..http import Response
from ..models import Finding
from .base import Check, ScanContext, register

SECRET_FIELD = re.compile(r"^(?:password|passwd|pwd|pass|user_?pass(?:word)?|password_?hash|hashed_?password|passphrase|secret(?:_?key)?|private_?key|otp|totp_?secret|mfa_?secret|security_?answer|cvv|cvc|pin_?code|pin)$", re.I)
PERSONAL_FIELD = re.compile(
    r"^(?:ssn|social_?security(?:_?number)?|national_?id(?:_?number)?|aadhaar(?:_?(?:no|number))?|aadhar(?:_?(?:no|number))?|pan(?:_?(?:no|number|card))?|passport(?:_?(?:no|number))?|tax_?id|"
    r"credit_?card(?:_?number)?|card_?number|iban|account_?number|date_?of_?birth|dob|birth_?date|email(?:_?address)?|phone(?:_?number)?|mobile(?:_?number)?|address|home_?address|salary|diagnosis|voter_?id)$",
    re.I,
)
STRONG = re.compile(r"ssn|social|national|aadh|pan|passport|tax|card|iban|account|birth|dob|salary|diagnosis|voter", re.I)


def luhn(digits: str) -> bool:
    total = 0
    for i, char in enumerate(reversed(digits)):
        value = int(char) * (2 if i % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


_D = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1), (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0))
_P = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1), (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8))


def verhoeff(digits: str) -> bool:
    """Checksum used by Aadhaar numbers."""
    check = 0
    for i, char in enumerate(reversed(digits)):
        check = _D[check][_P[i % 8][int(char)]]
    return check == 0


def personal_numbers(text: str) -> Counter[str]:
    """How many different identity or card numbers a text holds. Only checksum-proven or labelled numbers count."""
    found: dict[str, set[str]] = {}
    for match in re.finditer(r"(?<![\d.\-])(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))[ -]?\d{4}[ -]?\d{4}[ -]?\d{2,4}(?![\d.\-])", text):
        digits = re.sub(r"\D", "", match.group())
        if len(digits) in (15, 16) and luhn(digits) and len(set(digits)) > 4:
            found.setdefault("payment card", set()).add(digits)
    for match in re.finditer(r"(?<![\d.\-/])[2-9]\d{3}[ -]\d{4}[ -]\d{4}(?![\d.\-])", text):
        digits = re.sub(r"\D", "", match.group())
        if verhoeff(digits):
            found.setdefault("Aadhaar number", set()).add(digits)
    for match in re.finditer(r"(?<![\w-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])", text):
        if re.search(r"ssn|social.security", text[max(0, match.start() - 200) : match.end() + 60], re.I):
            found.setdefault("US social security number", set()).add(match.group())
    return Counter({kind: len(values) for kind, values in found.items()})


def records(node: Any) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from records(value)
    elif isinstance(node, list):
        for value in node[:500]:
            yield from records(value)


@register
class SensitiveDataCheck(Check):
    name = "sensitive_data"
    bug_class = "exposure.sensitive_data"
    risk = "safe"
    order = 27
    description = "Passwords, identity numbers, cards and lists of personal data in answers for anonymous visitors (values are masked; disclosure programs stop here)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        own_values = {str(v) for info in ctx.guard.policy.identities.values() for v in (info.get("headers") or {}).values()}
        findings: dict[str, Finding] = {}
        personal = False
        for resp in ctx.discovery.responses:
            if not resp.ok or resp.url in findings:
                continue
            anonymous = not own_values & set(resp.request_headers.values())
            finding = self._judge(resp, anonymous)
            if finding:
                findings[resp.url] = finding
                personal = personal or "personal-data" in finding.tags
        limits = ctx.guard.limits
        if personal and limits.government and limits.program_type in ("vdp", "bug_bounty"):
            # Disclosure policies ask testers to stop at the first sight of personal data and to report it.
            ctx.guard.stop("personal data was reached; the disclosure policy asks you to stop here and report it")
        return list(findings.values())

    def _judge(self, resp: Response, anonymous: bool) -> Finding | None:
        secrets: Counter[str] = Counter()
        personal: Counter[str] = Counter()
        if resp.json is not None and not re.search(r'"(?:swagger|openapi|\$schema)"\s*:', resp.body[:3000]):
            for record in records(resp.json):
                for key, value in record.items():
                    if value in (None, "", False, True) or isinstance(value, (dict, list)):
                        continue
                    if SECRET_FIELD.match(key) and not re.fullmatch(r"[*•xX]+|string|null", str(value)):
                        secrets[key] += 1
                    elif PERSONAL_FIELD.match(key):
                        personal[key] += 1
        numbers = personal_numbers(resp.body)
        strong = sum(n for k, n in personal.items() if STRONG.search(k)) + sum(numbers.values())
        people = max(personal.values(), default=0)
        path = urlsplit(resp.url).path
        if secrets:
            amount = max(secrets.values())
            return self._finding(resp, f"{path} returns passwords or secret codes", "critical" if anonymous else "high", f"fields {', '.join(secrets)} with {amount} value(s)", anonymous, True, "CWE-522")
        if strong >= (1 if anonymous else 3) or (anonymous and people >= 5):
            what = [f"{k} ({n})" for k, n in (personal + numbers).most_common(8)]
            return self._finding(resp, f"{path} returns personal data", "high" if strong else "medium", ", ".join(what), anonymous, True, "CWE-359")
        return None

    def _finding(self, resp: Response, title: str, severity: str, what: str, anonymous: bool, personal: bool, cwe: str) -> Finding:
        return Finding(
            title=title + (" without login" if anonymous else ""),
            bug_class=self.bug_class,
            severity=severity,
            url=resp.url,
            method=resp.method,
            parameter="response",
            confidence="confirmed" if cwe == "CWE-522" or anonymous else "likely",
            description=f"The answer contains {what}. The values were counted, not stored. " + ("No login was needed." if anonymous else "Check whether this account should see them."),
            impact="Personal data or passwords can be collected by strangers. Privacy laws usually require a quick report.",
            remediation="Return only the fields the page needs, never passwords or hashes, and check the caller's rights.",
            cwe=cwe,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if anonymous and severity != "medium" else "",
            evidence=[resp.evidence(body="<body hidden: it contains personal data>")],
            tags=["sensitive-data", *(["personal-data"] if personal else [])],
        )
