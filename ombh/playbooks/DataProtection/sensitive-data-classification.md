---
id: data-protection-sensitive-data-classification
name: "Sensitive Data Classification"
domain: DataProtection
version: 1
severity: medium
description: "Reviews data classification and tagging for stored and processed fields."
cwe: [CWE-200, CWE-359]
owasp: [A02:2021]
tags: [classification, sensitive, schema, data]
triggers: ["data classification", "sensitive data", "data inventory", "field classification"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/200.html
  - https://cwe.mitre.org/data/definitions/359.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Sensitive Data Classification

## Overview
Without a field-level classification teams cannot apply the right encryption, retention and access controls.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: data classification, sensitive data, data inventory, field classification.

## Detection Checklist
1. Confirm each stored field has an owner and classification such as public, internal, confidential or restricted.
2. Check secrets and personal data are identified in schemas, logs and analytics events.
3. Verify classification drives access reviews and retention rules.
4. Confirm new fields require a classification before release.

## Safe Verification
- Compare the data inventory with database schemas and analytics events and report unclassified fields.
- Confirm restricted fields are flagged in the test environment.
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
1. Maintain a machine-readable data catalog linked to schemas.
2. Review classifications on schema changes and new integrations.
3. Apply default restricted handling to unclassified fields.

## CWE and OWASP Mapping
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-pii-minimization`
- `data-protection-data-in-transit-encryption`
