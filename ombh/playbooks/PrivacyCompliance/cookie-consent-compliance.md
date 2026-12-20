---
id: privacy-compliance-cookie-consent-compliance
name: "Cookie Consent Compliance"
domain: PrivacyCompliance
version: 1
severity: low
description: "Reviews cookie inventory, banner behavior and policy alignment."
cwe: [CWE-359, CWE-539]
owasp: [A04:2021]
tags: [cookies, consent, banner, privacy]
triggers: ["cookie consent", "cookie banner", "cookie policy", "cookie audit"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/359.html
  - https://cwe.mitre.org/data/definitions/539.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Cookie Consent Compliance

## Overview
Cookie inventories drift as new scripts set cookies that the policy does not mention.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: cookie consent, cookie banner, cookie policy, cookie audit.

## Detection Checklist
1. Confirm every cookie and similar storage is categorized and documented with purpose and duration.
2. Check the consent banner offers reject and granular choices and does not use dark patterns.
3. Verify non-essential cookies do not load before consent.
4. Confirm cookie policy matches observed storage at runtime.

## Safe Verification
- Inspect cookies and storage set on a fresh test visit and compare them with the documented inventory.
- Confirm the reject choice prevents non-essential cookies.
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
1. Keep a cookie inventory updated with script and release changes.
2. Use a consent banner with equal accept and reject options and granular categories.
3. Re-audit browser storage after adding vendors.

## CWE and OWASP Mapping
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- CWE-539: https://cwe.mitre.org/data/definitions/539.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-third-party-data-sharing`
- `privacy-compliance-privacy-impact-assessment`
