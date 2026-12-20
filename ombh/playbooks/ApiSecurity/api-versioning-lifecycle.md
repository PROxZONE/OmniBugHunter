---
id: api-security-api-versioning-lifecycle
name: "API Versioning and Deprecation"
domain: ApiSecurity
version: 1
severity: low
description: "Reviews API version lifecycle and removal of old vulnerable behaviors."
cwe: [CWE-1059, CWE-1104]
owasp: [A01:2021]
tags: [versioning, deprecation, api, lifecycle]
triggers: ["api versioning", "deprecated endpoint", "api lifecycle", "version support"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# API Versioning and Deprecation

## Overview
Old API versions often retain weaker authentication or validation after newer versions fix them.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: api versioning, deprecated endpoint, api lifecycle, version support.

## Detection Checklist
1. Confirm supported API versions are documented with owners and end-of-life dates.
2. Check deprecated versions are monitored, rate limited and eventually removed.
3. Verify security fixes apply to all supported versions.
4. Confirm version selection cannot disable validation or authorization.

## Safe Verification
- Review version routing and confirm old versions cannot be reached by manipulating headers or paths.
- Confirm deprecated endpoints emit deprecation headers and are logged.
- Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: low.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Maintain a version support policy and automate sunset reminders.
2. Backport security fixes to all supported versions.
3. Remove or firewall retired versions behind the gateway.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-openapi-contract-validation`
- `api-security-graphql-query-limits`
