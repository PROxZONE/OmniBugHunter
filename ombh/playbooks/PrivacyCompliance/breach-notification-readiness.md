---
id: privacy-compliance-breach-notification-readiness
name: "Breach Notification Readiness"
domain: PrivacyCompliance
version: 1
severity: medium
description: "Reviews readiness to assess and notify data breaches within required timelines."
cwe: [CWE-1059, CWE-778]
owasp: [A04:2021]
tags: [breach, notification, incident, readiness]
triggers: ["breach notification", "incident readiness", "notification plan", "privacy incident"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/778.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Breach Notification Readiness

## Overview
Clear criteria, roles and templates allow timely notification and reduce harm.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: breach notification, incident readiness, notification plan, privacy incident.

## Detection Checklist
1. Confirm incident response plan defines what constitutes a reportable breach and who decides.
2. Check timelines for internal escalation, regulator and user notification are documented.
3. Verify contact lists, legal counsel and communication templates are maintained.
4. Confirm test exercises include privacy scenarios and evidence gathering.

## Safe Verification
- Run a tabletop exercise for a test data exposure scenario and confirm decisions and timelines are captured.
- Confirm notification templates and contacts are current.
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
1. Maintain a breach response playbook with decision trees and roles.
2. Exercise privacy scenarios annually and after major changes.
3. Keep evidence and decision records for post-incident review.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-778: https://cwe.mitre.org/data/definitions/778.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-privacy-data-mapping`
- `privacy-compliance-consent-and-tracking`
