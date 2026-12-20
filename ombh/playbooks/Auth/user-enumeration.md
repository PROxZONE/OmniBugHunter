---
id: auth-user-enumeration
name: "User Enumeration Resistance"
domain: Auth
version: 1
severity: medium
description: "Checks login, registration and recovery responses for account enumeration leaks."
cwe: [CWE-204, CWE-203]
owasp: [A07:2021]
tags: [enumeration, login, timing, registration]
triggers: ["user enumeration", "account enumeration", "login timing", "forgot password"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/204.html
  - https://cwe.mitre.org/data/definitions/203.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# User Enumeration Resistance

## Overview
Distinct status codes, messages or timing for known and unknown accounts let outsiders build verified account lists.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: user enumeration, account enumeration, login timing, forgot password.

## Detection Checklist
1. Compare responses for an existing and a non-existing test account on login, registration and reset.
2. Check status codes, body text, headers and timing for measurable differences.
3. Confirm recovery confirms the same generic outcome for both cases.
4. Verify timing is not skewed by early returns before password hashing.

## Safe Verification
- Test with two controlled identities and repeat each request three times to separate noise from consistent difference.
- Report only differences reproducible in both directions.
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
1. Use uniform generic responses and perform equivalent work on both branches including a dummy hash check.
2. Move account-specific messaging to out-of-band email.
3. Normalize status codes and body lengths on authentication endpoints.

## CWE and OWASP Mapping
- CWE-204: https://cwe.mitre.org/data/definitions/204.html
- CWE-203: https://cwe.mitre.org/data/definitions/203.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-login-rate-limiting`
- `auth-credential-recovery`
