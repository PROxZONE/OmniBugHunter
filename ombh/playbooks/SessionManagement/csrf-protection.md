---
id: session-management-csrf-protection
name: "Cross-Site Request Forgery Protection"
domain: SessionManagement
version: 1
severity: high
description: "Reviews state-changing requests for anti-CSRF defenses and origin validation."
cwe: [CWE-352]
owasp: [A07:2021]
tags: [csrf, token, samesite, state-change]
triggers: ["csrf protection", "anti-forgery token", "samesite cookie", "state-changing request"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/352.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Cross-Site Request Forgery Protection

## Overview
Browser-driven requests that carry ambient cookies can trigger unwanted state changes when no token or origin check exists.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: csrf protection, anti-forgery token, samesite cookie, state-changing request.

## Detection Checklist
1. Confirm state-changing endpoints require a per-session anti-forgery token or equivalent double-submit defense.
2. Check SameSite cookies and Origin or Referer validation are enabled as additional layers.
3. Verify GET requests never change state.
4. Confirm token validation happens before side effects and fails closed.

## Safe Verification
- Submit a test state-changing form from a cross-origin local test page and confirm the action is rejected.
- Confirm the same action with a valid token in the test harness succeeds.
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
1. Use the framework anti-CSRF middleware for cookie-based sessions.
2. Prefer SameSite Lax or Strict and validate Origin headers.
3. Keep tokens session-bound and rotate them on login.

## CWE and OWASP Mapping
- CWE-352: https://cwe.mitre.org/data/definitions/352.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-session-storage-server-side`
- `session-management-concurrent-session-control`
