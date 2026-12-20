---
id: session-management-logout-session-invalidation
name: "Logout and Session Invalidation"
domain: SessionManagement
version: 1
severity: medium
description: "Reviews logout, password change and account disable flows for full session invalidation."
cwe: [CWE-613, CWE-384]
owasp: [A07:2021]
tags: [logout, invalidation, session, revoke]
triggers: ["logout invalidation", "server-side logout", "session revocation", "clear session"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/613.html
  - https://cwe.mitre.org/data/definitions/384.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Logout and Session Invalidation

## Overview
Logout that only clears the client cookie leaves server sessions usable if the token was copied.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: logout invalidation, server-side logout, session revocation, clear session.

## Detection Checklist
1. Confirm logout deletes the server-side session record and revokes refresh tokens.
2. Check password change, email change and MFA reset invalidate all other sessions.
3. Verify federated logout ends the identity provider session where applicable.
4. Confirm logout responses include cache prevention headers.

## Safe Verification
- Capture a test session cookie then log out and confirm reuse of the old cookie fails.
- Confirm changing a test password invalidates sessions on a second device.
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
1. Invalidate sessions server-side and maintain a revocation list for stateless tokens.
2. Offer a sign-out-everywhere action and invoke it on credential changes.
3. Set Cache-Control no-store on authenticated responses.

## CWE and OWASP Mapping
- CWE-613: https://cwe.mitre.org/data/definitions/613.html
- CWE-384: https://cwe.mitre.org/data/definitions/384.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-csrf-protection`
- `session-management-session-storage-server-side`
