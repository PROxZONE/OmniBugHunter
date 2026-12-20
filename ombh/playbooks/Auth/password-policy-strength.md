---
id: auth-password-policy-strength
name: "Password Policy and Credential Hygiene"
domain: Auth
version: 1
severity: medium
description: "Reviews password policy for length-based strength, breached-password screening and rotation rules."
cwe: [CWE-521, CWE-1391]
owasp: [A07:2021]
tags: [policy, length, blocklist, hygiene]
triggers: ["password policy", "minimum length", "breached password", "password rotation", "passphrase"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/521.html
  - https://cwe.mitre.org/data/definitions/1391.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Password Policy and Credential Hygiene

## Overview
Modern guidance favors long passphrases, breached-password screening and no arbitrary composition or periodic rotation rules.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: password policy, minimum length, breached password, password rotation.

## Detection Checklist
1. Confirm a minimum length of 12 characters for single-factor accounts and support for long passphrases.
2. Check breached and common passwords are rejected at registration and reset.
3. Confirm forced periodic rotation is removed unless compromise is suspected.
4. Verify policy messages explain requirements without echoing candidate values.

## Safe Verification
- Submit representative weak and long passphrase values to a test account and confirm decisions match the documented policy.
- Confirm errors do not reveal whether an account exists.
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
1. Enforce length first and screen against a vetted breached-password blocklist.
2. Remove composition rules that push users toward predictable patterns.
3. Support paste and password managers without blocking autocomplete.

## CWE and OWASP Mapping
- CWE-521: https://cwe.mitre.org/data/definitions/521.html
- CWE-1391: https://cwe.mitre.org/data/definitions/1391.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-multi-factor-authentication`
- `auth-user-enumeration`
