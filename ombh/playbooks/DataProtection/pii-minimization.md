---
id: data-protection-pii-minimization
name: "PII Minimization and Retention"
domain: DataProtection
version: 1
severity: medium
description: "Reviews collection and storage of personal data against necessity and retention rules."
cwe: [CWE-359, CWE-212]
owasp: [A02:2021]
tags: [pii, minimization, retention, privacy]
triggers: ["pii minimization", "data retention", "collect only needed", "personal data"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/359.html
  - https://cwe.mitre.org/data/definitions/212.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# PII Minimization and Retention

## Overview
Excess personal data increases breach impact and rarely has a product need.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: pii minimization, data retention, collect only needed, personal data.

## Detection Checklist
1. Confirm forms, APIs and events collect only fields required for the stated purpose.
2. Check retention periods are defined per data type and enforced by scheduled deletion or anonymization.
3. Verify debug and staging environments do not contain unmasked production personal data.
4. Confirm third-party analytics receive minimized identifiers.

## Safe Verification
- Compare collected fields against documented purpose and flag unused sensitive fields.
- Confirm a test record reaches its retention limit and is deleted or anonymized.
- Review configuration and sample test data only; mask any personal or secret values before recording evidence.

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
1. Remove unneeded fields at the schema and collection layer.
2. Implement automated retention jobs with dry-run reporting.
3. Use masked or synthetic datasets for testing.

## CWE and OWASP Mapping
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- CWE-212: https://cwe.mitre.org/data/definitions/212.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-data-in-transit-encryption`
- `data-protection-data-at-rest-encryption`
