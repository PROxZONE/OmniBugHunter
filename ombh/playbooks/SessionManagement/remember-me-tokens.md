---
id: session-management-remember-me-tokens
name: "Persistent Remember-Me Tokens"
domain: SessionManagement
version: 1
severity: high
description: "Reviews persistent login tokens for rotation, theft detection and revocation."
cwe: [CWE-539, CWE-384]
owasp: [A07:2021]
tags: [remember-me, persistent, token, cookie]
triggers: ["remember me token", "persistent login", "long-lived session", "token rotation"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/539.html
  - https://cwe.mitre.org/data/definitions/384.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Persistent Remember-Me Tokens

## Overview
Long-lived remember-me cookies are high-value targets and need rotation and theft detection.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: remember me token, persistent login, long-lived session, token rotation.

## Detection Checklist
1. Confirm persistent tokens are random, stored hashed and bound to a user and device record.
2. Check tokens rotate on every use and reuse of an old token revokes the family.
3. Verify persistent tokens expire after a bounded period and are revoked on logout or password change.
4. Confirm cookies are HttpOnly, Secure and scoped to the authentication path.

## Safe Verification
- Use a test account to confirm a rotated remember-me token invalidates its predecessor and reuse triggers revocation.
- Confirm logout deletes the server-side token record.
- Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions.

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
1. Implement rotating token families with reuse detection and hashed storage.
2. Bind tokens to device metadata and notify on new devices.
3. Revoke all persistent tokens on credential changes.

## CWE and OWASP Mapping
- CWE-539: https://cwe.mitre.org/data/definitions/539.html
- CWE-384: https://cwe.mitre.org/data/definitions/384.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-session-revocation-events`
- `session-management-session-fixation`
