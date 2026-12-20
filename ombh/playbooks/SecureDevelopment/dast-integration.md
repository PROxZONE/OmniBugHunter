---
id: secure-development-dast-integration
name: "Dynamic Analysis Integration"
domain: SecureDevelopment
version: 1
severity: medium
description: "Reviews dynamic security testing against running test environments."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [dast, dynamic, staging, scanning]
triggers: ["dynamic analysis", "dast", "staging scan", "runtime testing"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Dynamic Analysis Integration

## Overview
Runtime testing finds misconfigurations and control gaps that static analysis cannot see.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: dynamic analysis, dast, staging scan, runtime testing.

## Detection Checklist
1. Confirm DAST runs against an isolated test environment with dedicated test accounts and scoped targets.
2. Check scans cover authentication, session, headers and access control checks.
3. Verify findings are deduplicated with SAST and routed to owners.
4. Confirm scans do not touch production data or exceed approved scope.

## Safe Verification
- Run a passive scan profile against a local test deployment and confirm it completes and reports findings.
- Confirm the scan target allowlist excludes production.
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
1. Run authenticated scans in staging on a schedule and on release candidates.
2. Keep scanner scope and rate limits documented and approved.
3. Track findings to closure and retest fixes.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-code-review-gates`
- `secure-development-developer-security-training`
