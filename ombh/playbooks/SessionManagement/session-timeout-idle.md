---
id: session-management-session-timeout-idle
name: "Session Timeout and Idle Expiry"
domain: SessionManagement
version: 1
severity: medium
description: "Reviews idle and absolute session lifetimes and server-side expiry enforcement."
cwe: [CWE-613]
owasp: [A07:2021]
tags: [timeout, idle, expiry, session]
triggers: ["session timeout", "idle timeout", "absolute expiry", "session lifetime"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/613.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Session Timeout and Idle Expiry

## Overview
Sessions that never expire remain usable indefinitely after theft or when a device is left unattended.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: session timeout, idle timeout, absolute expiry, session lifetime.

## Detection Checklist
1. Confirm idle timeout and absolute maximum lifetime are defined for user and privileged sessions.
2. Check expiry is enforced server-side rather than only in cookie Max-Age.
3. Verify privileged sessions and re-authentication windows are shorter for sensitive actions.
4. Confirm expired sessions are removed from storage and return 401.

## Safe Verification
- Leave a test session idle past the configured test timeout and confirm the next request is rejected.
- Confirm a refreshed session still respects the absolute maximum lifetime.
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
1. Store expiry with the server-side session record and check on every request.
2. Enforce shorter re-authentication windows for sensitive operations.
3. Clean up expired session records on a schedule.

## CWE and OWASP Mapping
- CWE-613: https://cwe.mitre.org/data/definitions/613.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-session-token-entropy`
- `session-management-logout-session-invalidation`
