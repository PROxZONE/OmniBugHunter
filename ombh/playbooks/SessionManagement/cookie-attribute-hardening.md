---
id: session-management-cookie-attribute-hardening
name: "Cookie Attribute Hardening"
domain: SessionManagement
version: 1
severity: medium
description: "Reviews cookie attributes for session and sensitive cookies."
cwe: [CWE-614, CWE-1004]
owasp: [A07:2021]
tags: [cookies, secure, httponly, samesite]
triggers: ["cookie flags", "secure cookie", "httponly", "samesite attribute"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/614.html
  - https://cwe.mitre.org/data/definitions/1004.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Cookie Attribute Hardening

## Overview
Missing Secure, HttpOnly or SameSite attributes expose cookies to network sniffing, script access or cross-site sending.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: cookie flags, secure cookie, httponly, samesite attribute.

## Detection Checklist
1. Confirm session and authentication cookies set Secure, HttpOnly, Path and SameSite values.
2. Check SameSite is Lax or Strict for session cookies and None only with Secure when cross-site use is required.
3. Verify cookie prefixes such as double underscore host are used where appropriate.
4. Confirm sensitive cookies have bounded lifetime and domain scope.

## Safe Verification
- Inspect Set-Cookie headers from a test login and confirm all required attributes are present.
- Confirm cookies are not scoped to parent domains unnecessarily.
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
1. Set secure defaults in one cookie helper used by the framework.
2. Avoid storing sensitive state in client-readable cookies.
3. Review cookie changes in code review with the session policy.

## CWE and OWASP Mapping
- CWE-614: https://cwe.mitre.org/data/definitions/614.html
- CWE-1004: https://cwe.mitre.org/data/definitions/1004.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-session-timeout-idle`
- `session-management-session-token-entropy`
