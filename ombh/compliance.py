"""Map findings to the standards that security teams and public bodies report against."""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

from .models import Finding

OWASP_2025 = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
OWASP_API_2023 = {
    "API1": "Broken Object Level Authorization",
    "API2": "Broken Authentication",
    "API3": "Broken Object Property Level Authorization",
    "API4": "Unrestricted Resource Consumption",
    "API5": "Broken Function Level Authorization",
    "API6": "Unrestricted Access to Sensitive Business Flows",
    "API7": "Server Side Request Forgery",
    "API8": "Security Misconfiguration",
    "API9": "Improper Inventory Management",
}
NIST_800_53 = {
    "AC-3": "Access Enforcement",
    "AC-6": "Least Privilege",
    "AC-7": "Unsuccessful Logon Attempts",
    "CM-6": "Configuration Settings",
    "CM-7": "Least Functionality",
    "IA-2": "Identification and Authentication",
    "IA-5": "Authenticator Management",
    "SA-22": "Unsupported System Components",
    "SC-5": "Denial-of-service Protection",
    "SC-7": "Boundary Protection",
    "SC-8": "Transmission Confidentiality and Integrity",
    "SC-13": "Cryptographic Protection",
    "SC-20": "Secure Name/Address Resolution Service",
    "SC-23": "Session Authenticity",
    "SC-28": "Protection of Information at Rest",
    "SI-2": "Flaw Remediation",
    "SI-7": "Software, Firmware, and Information Integrity",
    "SI-8": "Spam Protection",
    "SI-10": "Information Input Validation",
    "SI-11": "Error Handling",
}

# The longest matching prefix of the bug class wins: (OWASP Top 10, OWASP API Top 10 or "", NIST controls).
_RULES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "access_control": ("A01", "API5", ("AC-3", "AC-6")),
    "access_control.bola": ("A01", "API1", ("AC-3",)),
    "access_control.bola_write": ("A01", "API1", ("AC-3",)),
    "access_control.idor": ("A01", "API1", ("AC-3",)),
    "access_control.mass_assignment": ("A01", "API3", ("AC-3", "SI-10")),
    "access_control.missing_authentication": ("A01", "API2", ("AC-3", "IA-2")),
    "api": ("A02", "API9", ("CM-7",)),
    "auth": ("A07", "API2", ("IA-2", "IA-5")),
    "auth.missing_rate_limit": ("A07", "API4", ("AC-7", "SC-5")),
    "auth.session_fixation": ("A07", "API2", ("SC-23",)),
    "business_logic": ("A06", "API6", ("SI-10",)),
    "cache": ("A02", "API8", ("SC-28", "SI-10")),
    "component": ("A03", "", ("SI-2",)),
    "component.end_of_support": ("A03", "", ("SA-22", "SI-2")),
    "cors": ("A02", "API8", ("AC-3", "CM-6")),
    "crypto": ("A04", "", ("SC-8", "SC-13")),
    "csrf": ("A01", "", ("SC-23",)),
    "deserialization": ("A08", "", ("SI-7", "SI-10")),
    "dns": ("A02", "API9", ("SC-20", "CM-6")),
    "exposure": ("A02", "API8", ("CM-7", "AC-3")),
    "exposure.network_service": ("A02", "", ("SC-7", "CM-7")),
    "exposure.secret": ("A02", "", ("IA-5",)),
    "exposure.sensitive_data": ("A01", "API3", ("AC-3", "SC-28")),
    "exposure.stack_trace": ("A10", "API8", ("SI-11",)),
    "exposure.unauthenticated_service": ("A02", "API2", ("IA-2", "SC-7")),
    "injection": ("A05", "", ("SI-10",)),
    "injection.file_upload": ("A06", "", ("SI-10",)),
    "injection.log4shell": ("A03", "", ("SI-2", "SI-10")),
    "injection.path_traversal": ("A01", "", ("AC-3", "SI-10")),
    "llm": ("A05", "", ("SI-10",)),
    "misconfig": ("A02", "API8", ("CM-6",)),
    "misconfig.cookie_flags": ("A02", "", ("SC-23",)),
    "misconfig.dns": ("A02", "", ("SC-20",)),
    "misconfig.email": ("A02", "", ("SI-8",)),
    "misconfig.missing_sri": ("A08", "", ("SI-7",)),
    "php": ("A07", "", ("IA-2", "SI-10")),
    "race_condition": ("A06", "API6", ("SI-10",)),
    "redirect": ("A01", "", ("SI-10",)),
    "ssrf": ("A01", "API7", ("SC-7", "SI-10")),
    "technology": ("A02", "", ("CM-7",)),
    "technology.known_vulnerability": ("A03", "", ("SI-2",)),
    "injection.prototype_pollution": ("A08", "API3", ("SI-7", "SI-10")),
    "injection.shellshock": ("A03", "", ("SI-2", "SI-10")),
    "injection.struts_ognl": ("A03", "", ("SI-2", "SI-10")),
    "injection.spring4shell": ("A03", "", ("SI-2", "SI-10")),
    "injection.text4shell": ("A03", "", ("SI-2", "SI-10")),
    "auth.mfa": ("A07", "API2", ("IA-2", "AC-7")),
    "availability": ("A10", "", ("SC-5",)),
    "client": ("A05", "", ("SI-10",)),
    "client.prototype_pollution": ("A08", "", ("SI-7", "SI-10")),
    "client.token_storage": ("A04", "", ("SC-28", "IA-5")),
    "cloud": ("A02", "API8", ("CM-6", "AC-6")),
    "cloud.excessive_permissions": ("A01", "", ("AC-6",)),
    "cloud.privilege_escalation": ("A01", "", ("AC-6",)),
    "cloud.public_storage": ("A01", "", ("AC-3", "SC-28")),
    "concurrency": ("A10", "", ("SC-5",)),
    "data": ("A10", "", ("SI-10",)),
    "dos": ("A10", "API4", ("SC-5",)),
    "hardware": ("A03", "", ("SI-2",)),
    "http": ("A02", "", ("SI-10", "SC-7")),
    "memory": ("A05", "", ("SI-10",)),
    "misconfig.file_permissions": ("A01", "", ("AC-3", "AC-6")),
    "mobile": ("A02", "", ("CM-6",)),
    "mobile.cleartext": ("A04", "", ("SC-8",)),
    "mobile.insecure_storage": ("A04", "", ("SC-28",)),
    "numeric": ("A10", "", ("SI-10",)),
    "resource": ("A10", "", ("SC-5",)),
    "session": ("A07", "", ("SC-23",)),
    "supply_chain": ("A03", "", ("SI-7", "SI-2")),
    "supply_chain.secret_exposure": ("A02", "", ("IA-5",)),
}
_DEFAULT = ("A02", "", ("CM-6",))


def references(finding: Finding | str) -> dict[str, Any]:
    """The categories one finding (or bug class) belongs to."""
    name = finding if isinstance(finding, str) else finding.bug_class
    rule = _DEFAULT
    while name:
        if name in _RULES:
            rule = _RULES[name]
            break
        name = name.rpartition(".")[0]
    top10, api, nist = rule
    out: dict[str, Any] = {
        "owasp": f"{top10}:2025 {OWASP_2025[top10]}",
        "owasp_api": f"{api}:2023 {OWASP_API_2023[api]}" if api else "",
        "nist": [f"{c} {NIST_800_53[c]}" for c in nist],
        "cwe": "" if isinstance(finding, str) else finding.cwe,
    }
    if not isinstance(finding, str) and "known-exploited" in finding.tags:
        out["kev"] = "Listed in the CISA Known Exploited Vulnerabilities catalog"
    return out


def summary(findings: Iterable[Finding]) -> dict[str, dict[str, int]]:
    """How many findings fall under each category."""
    counts: dict[str, Counter] = {"owasp": Counter(), "owasp_api": Counter(), "nist": Counter()}
    for finding in findings:
        refs = references(finding)
        counts["owasp"][refs["owasp"]] += 1
        if refs["owasp_api"]:
            counts["owasp_api"][refs["owasp_api"]] += 1
        counts["nist"].update(refs["nist"])
    return {k: dict(sorted(v.items())) for k, v in counts.items()}
