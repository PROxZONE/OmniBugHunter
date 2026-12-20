---
id: privacy-compliance-cross-border-data-transfer
name: "Cross-Border Data Transfer Controls"
domain: PrivacyCompliance
version: 1
severity: low
description: "Reviews data residency and cross-border transfer controls."
cwe: [CWE-359, CWE-1059]
owasp: [A04:2021]
tags: [transfer, region, residency, privacy]
triggers: ["cross-border transfer", "data residency", "regional storage", "transfer controls"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/359.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Cross-Border Data Transfer Controls

## Overview
Data stored or processed in unexpected regions can violate commitments and complicate access.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: cross-border transfer, data residency, regional storage, transfer controls.

## Detection Checklist
1. Confirm storage regions and processing locations are configured and documented per data category.
2. Check backups, logs, analytics and vendors honor residency requirements.
3. Verify transfers use approved safeguards and are recorded.
4. Confirm new services cannot replicate data outside allowed regions by default.

## Safe Verification
- Inspect test storage and service region settings and confirm they match the documented residency requirements.
- Confirm replication outside allowed regions is blocked.
- Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data.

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
1. Configure regional storage, backups and logs by default with policy constraints.
2. Document approved transfers and safeguards.
3. Review new integrations and services for region impact.

## CWE and OWASP Mapping
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-breach-notification-readiness`
- `privacy-compliance-privacy-data-mapping`
