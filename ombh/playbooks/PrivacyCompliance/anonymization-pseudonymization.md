---
id: privacy-compliance-anonymization-pseudonymization
name: "Anonymization and Pseudonymization"
domain: PrivacyCompliance
version: 1
severity: medium
description: "Reviews techniques for reducing identifiability of data used in analytics and testing."
cwe: [CWE-359, CWE-200]
owasp: [A04:2021]
tags: [anonymization, pseudonymization, masking, privacy]
triggers: ["anonymization", "pseudonymization", "data masking", "de-identification"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/359.html
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Anonymization and Pseudonymization

## Overview
Weak de-identification can be reversed by combining fields or accessing the mapping keys.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: anonymization, pseudonymization, data masking, de-identification.

## Detection Checklist
1. Confirm direct identifiers are removed and quasi-identifiers are generalized or aggregated where needed.
2. Check pseudonymization keys are stored separately with restricted access and rotation.
3. Verify datasets are tested for re-identification risk before release.
4. Confirm production data is not copied unmasked into test environments.

## Safe Verification
- Attempt to re-identify a sample test dataset using available fields and confirm it is not feasible.
- Confirm mapping keys are inaccessible to dataset consumers.
- Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data.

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
1. Use vetted de-identification libraries and document transformations.
2. Separate and protect mapping keys.
3. Prefer synthetic or aggregated data for testing and analytics.

## CWE and OWASP Mapping
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-cross-border-data-transfer`
- `privacy-compliance-breach-notification-readiness`
