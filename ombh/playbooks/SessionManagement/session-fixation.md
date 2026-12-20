---
id: session-management-session-fixation
name: "Session Fixation Defense"
domain: SessionManagement
version: 1
severity: high
description: "Reviews session identifier rotation and invalidation around authentication events."
cwe: [CWE-384]
owasp: [A07:2021]
tags: [session, fixation, rotation, login]
triggers: ["session fixation", "session id rotation", "session cookie reuse", "login session"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/384.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Session Fixation Defense

## Overview
A session identifier that survives login lets someone who set or observed it inherit the authenticated session.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: session fixation, session id rotation, session cookie reuse, login session.

## Detection Checklist
1. Confirm a new unpredictable session identifier is issued on login, MFA completion and privilege change.
2. Check the previous identifier is invalidated server-side and cannot be replayed.
3. Verify session identifiers are never accepted from URL parameters or request bodies.
4. Confirm logout invalidates the identifier and clears the cookie.

## Safe Verification
- With a test account compare the cookie before and after login and confirm the value changes and the old value returns 401 or 403.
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
1. Rotate identifiers on every authentication state change with server-generated randomness.
2. Invalidate old session records atomically.
3. Mark cookies Secure, HttpOnly and SameSite with a defined idle timeout.

## CWE and OWASP Mapping
- CWE-384: https://cwe.mitre.org/data/definitions/384.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-cookie-attribute-hardening`
- `session-management-session-timeout-idle`
