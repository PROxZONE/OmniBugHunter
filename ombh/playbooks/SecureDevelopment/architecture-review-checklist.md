---
id: secure-development-architecture-review-checklist
name: "Architecture Security Review"
domain: SecureDevelopment
version: 1
severity: medium
description: "Reviews architecture security reviews for trust boundaries, data flows and resilience."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [architecture, review, design, checklist]
triggers: ["architecture security review", "design review checklist", "system design", "trust boundary"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Architecture Security Review

## Overview
Architecture reviews catch systemic gaps such as shared credentials, missing isolation and single points of failure.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: architecture security review, design review checklist, system design, trust boundary.

## Detection Checklist
1. Confirm the review covers trust boundaries, data classification, identity, network zones and key management.
2. Check failure modes, logging and recovery paths are considered.
3. Verify third-party integrations and their data sharing are documented.
4. Confirm decisions and accepted risks are recorded.

## Safe Verification
- Review a test architecture diagram and confirm each trust boundary has an authentication and authorization control.
- Confirm accepted risks have owners and review dates.
- Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: medium.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Use a standard architecture review checklist and record decisions as ADRs.
2. Review changes that cross trust boundaries or add integrations.
3. Revisit architecture after incidents and major scaling changes.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-release-readiness-checklist`
- `secure-development-threat-modeling`
