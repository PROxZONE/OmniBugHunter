---
id: auth-login-rate-limiting
name: "Login Rate Limiting and Lockout"
domain: Auth
version: 1
severity: medium
description: "Reviews throttling, progressive delay and lockout behavior on authentication endpoints."
cwe: [CWE-307, CWE-799]
owasp: [A07:2021]
tags: [rate-limit, lockout, throttle, login]
triggers: ["login rate limiting", "account lockout", "brute force protection", "throttling"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/307.html
  - https://cwe.mitre.org/data/definitions/799.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Login Rate Limiting and Lockout

## Overview
Without server-side throttling, authentication endpoints allow high-volume credential testing against every account.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: login rate limiting, account lockout, brute force protection, throttling.

## Detection Checklist
1. Send a bounded burst of failed logins for one test account and observe 429, 503 or lockout responses.
2. Check limits apply per account, per source and globally rather than per client-supplied header.
3. Confirm successful login does not incorrectly reset an active lockout counter.
4. Verify lockout recovery is self-service and does not create a denial-of-service path.

## Safe Verification
- Use a dedicated test account and at most twenty requests then stop on the first 429 or lockout.
- Confirm the limit key cannot be spoofed through forwarded-for headers or device identifiers.
- Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts.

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
1. Apply token-bucket limits per account and source with exponential backoff and alerting.
2. Keep lockout temporary and notify the owner rather than locking permanently.
3. Expose Retry-After headers and apply consistent limits to all authentication endpoints.

## CWE and OWASP Mapping
- CWE-307: https://cwe.mitre.org/data/definitions/307.html
- CWE-799: https://cwe.mitre.org/data/definitions/799.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-credential-recovery`
- `auth-oauth-oidc-flows`
