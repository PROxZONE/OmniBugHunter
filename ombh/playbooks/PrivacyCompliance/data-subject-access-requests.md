---
id: privacy-compliance-data-subject-access-requests
name: "Data Subject Access Requests"
domain: PrivacyCompliance
version: 1
severity: medium
description: "Reviews handling of access, correction and deletion requests from users."
cwe: [CWE-359, CWE-200]
owasp: [A04:2021]
tags: [dsar, access-request, privacy, export]
triggers: ["data subject access request", "privacy request", "user data export", "erasure request"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/359.html
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Data Subject Access Requests

## Overview
Subject rights depend on accurate identity verification and complete data retrieval across systems.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: data subject access request, privacy request, user data export, erasure request.

## Detection Checklist
1. Confirm request intake verifies identity proportionally before disclosing or deleting data.
2. Check retrieval covers primary stores, backups, analytics and vendors within required timelines.
3. Verify responses redact third-party data and internal notes.
4. Confirm requests and actions are logged for accountability.

## Safe Verification
- Walk a test account through a data access request in a test environment and confirm the exported data is complete and identity was verified.
- Confirm another test account's request is denied.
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
1. Maintain a documented request workflow with identity checks and timelines.
2. Automate collection across data stores with manual validation.
3. Log request handling and track completion metrics.

## CWE and OWASP Mapping
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-data-retention-deletion`
- `privacy-compliance-cookie-consent-compliance`
