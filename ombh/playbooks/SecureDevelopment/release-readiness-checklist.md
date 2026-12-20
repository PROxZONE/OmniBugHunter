---
id: secure-development-release-readiness-checklist
name: "Security Release Readiness"
domain: SecureDevelopment
version: 1
severity: medium
description: "Reviews security checks performed before a release or go-live."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [release, checklist, readiness, deploy]
triggers: ["release readiness", "security release checklist", "deploy checks", "go-live review"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Security Release Readiness

## Overview
Releases can ship with debug settings, missing headers or unpatched dependencies when no final checklist exists.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: release readiness, security release checklist, deploy checks, go-live review.

## Detection Checklist
1. Confirm release checklist covers dependency scans, secret scans, configuration hardening, migrations and rollback.
2. Check production settings are verified in the target environment before traffic.
3. Verify monitoring, alerting and runbooks are ready for new features.
4. Confirm rollback or feature-flag plan exists for security-relevant changes.

## Safe Verification
- Run the release checklist against a test build and confirm each item has evidence or an approved exception.
- Confirm rollback was exercised in a test environment.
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
1. Automate release readiness checks in the pipeline.
2. Require recorded sign-off for exceptions.
3. Review the checklist after incidents and add missing items.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-threat-modeling`
- `secure-development-secure-code-review`
