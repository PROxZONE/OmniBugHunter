---
id: privacy-compliance-consent-and-tracking
name: "Consent and Tracking Controls"
domain: PrivacyCompliance
version: 1
severity: medium
description: "Reviews consent collection and enforcement for tracking and non-essential cookies."
cwe: [CWE-359, CWE-539]
owasp: [A04:2021]
tags: [consent, tracking, analytics, cookies]
triggers: ["consent management", "tracking controls", "non-essential cookies", "opt out"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/359.html
  - https://cwe.mitre.org/data/definitions/539.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Consent and Tracking Controls

## Overview
Tracking that loads before consent or ignores opt-out breaks user expectations and privacy rules.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: consent management, tracking controls, non-essential cookies, opt out.

## Detection Checklist
1. Confirm non-essential trackers and cookies load only after affirmative consent where required.
2. Check consent choices are stored with timestamp, version and scope and can be withdrawn.
3. Verify opt-out is honored server-side and across tags, not only the UI.
4. Confirm essential and non-essential storage are clearly separated.

## Safe Verification
- Test a fresh session with tracking blocked and confirm no non-essential requests occur before consent.
- Confirm withdrawing consent stops further tracking events.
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
1. Use a consent management platform integrated with tag governance.
2. Gate scripts behind consent state and re-check on change.
3. Record consent version and provide an easy withdrawal path.

## CWE and OWASP Mapping
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- CWE-539: https://cwe.mitre.org/data/definitions/539.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-data-subject-access-requests`
- `privacy-compliance-data-retention-deletion`
