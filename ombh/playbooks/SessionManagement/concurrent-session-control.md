---
id: session-management-concurrent-session-control
name: "Concurrent Session Control"
domain: SessionManagement
version: 1
severity: low
description: "Reviews policies and visibility for concurrent user sessions."
cwe: [CWE-613]
owasp: [A07:2021]
tags: [concurrent, sessions, limit, devices]
triggers: ["concurrent sessions", "session limit", "active devices", "session policy"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/613.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Concurrent Session Control

## Overview
Users need visibility and control over active sessions to detect and stop unauthorized access.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: concurrent sessions, session limit, active devices, session policy.

## Detection Checklist
1. Confirm active sessions can be listed with device, time and approximate location.
2. Check a sign-out action exists for individual and all sessions.
3. Verify concurrent session limits are configurable for privileged accounts.
4. Confirm session list data is scoped to the authenticated user.

## Safe Verification
- Confirm a test user can list and revoke a second session and that revocation takes effect immediately.
- Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions.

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
1. Provide a sessions page with revocation controls and email notification on new device login.
2. Make limits configurable per role.
3. Log session creation and revocation events.

## CWE and OWASP Mapping
- CWE-613: https://cwe.mitre.org/data/definitions/613.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-remember-me-tokens`
- `session-management-session-revocation-events`
