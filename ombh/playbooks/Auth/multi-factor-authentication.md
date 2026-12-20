---
id: auth-multi-factor-authentication
name: "Multi-Factor Authentication Enforcement"
domain: Auth
version: 1
severity: high
description: "Evaluates MFA coverage, server-side factor verification and fallback paths."
cwe: [CWE-287, CWE-308]
owasp: [A07:2021]
tags: [mfa, totp, webauthn, factor, enrollment]
triggers: ["multi-factor authentication", "mfa enforcement", "totp replay", "webauthn", "factor reset"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/287.html
  - https://cwe.mitre.org/data/definitions/308.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Multi-Factor Authentication Enforcement

## Overview
MFA is effective only when enforced for privileged actions, verified server-side and not weakened by fallback options.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: multi-factor authentication, mfa enforcement, totp replay, webauthn.

## Detection Checklist
1. Confirm MFA is required for administrators and sensitive actions such as payouts or key creation.
2. Check TOTP codes are single-use, time-window bound and verified server-side.
3. Verify email or recovery fallbacks are single-use and rate limited.
4. Confirm factor reset requires re-authentication and notifies the owner.

## Safe Verification
- Enroll a test account with TOTP and confirm a reused code is rejected.
- Confirm disabling MFA requires the current password and a fresh factor challenge.
- Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: high.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Default MFA to required for privileged roles and prefer phishing-resistant WebAuthn.
2. Store recovery codes hashed and single-use and regenerate them on reset.
3. Rate limit factor verification and alert owners on changes.

## CWE and OWASP Mapping
- CWE-287: https://cwe.mitre.org/data/definitions/287.html
- CWE-308: https://cwe.mitre.org/data/definitions/308.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-user-enumeration`
- `auth-login-rate-limiting`
