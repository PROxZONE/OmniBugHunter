---
id: session-management-session-revocation-events
name: "Session Revocation on Credential Change"
domain: SessionManagement
version: 1
severity: medium
description: "Reviews how credential and account changes revoke existing sessions and tokens."
cwe: [CWE-613, CWE-620]
owasp: [A07:2021]
tags: [revocation, password-change, events, sessions]
triggers: ["session revocation", "password change sessions", "credential change invalidation", "sign out everywhere"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/613.html
  - https://cwe.mitre.org/data/definitions/620.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Session Revocation on Credential Change

## Overview
Sessions and tokens that survive credential changes keep working for an attacker who already has access.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: session revocation, password change sessions, credential change invalidation, sign out everywhere.

## Detection Checklist
1. Confirm password reset, password change, MFA change and account disable revoke sessions and refresh tokens.
2. Check revocation propagates to stateless tokens through short lifetimes or a revocation store.
3. Verify revocation events are logged and notified to the account owner.
4. Confirm role changes take effect on existing sessions without requiring logout.

## Safe Verification
- Change a test account password and confirm a previously captured session and refresh token are rejected.
- Confirm role downgrade removes access immediately.
- Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions.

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
1. Publish credential change events that invalidate sessions and token families.
2. Keep access tokens short-lived with refresh rotation.
3. Notify owners of security-sensitive account changes.

## CWE and OWASP Mapping
- CWE-613: https://cwe.mitre.org/data/definitions/613.html
- CWE-620: https://cwe.mitre.org/data/definitions/620.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-session-fixation`
- `session-management-cookie-attribute-hardening`
