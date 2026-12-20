---
id: auth-password-storage-hashing
name: "Password Storage and Hashing"
domain: Auth
version: 1
severity: high
description: "Reviews password storage for adaptive salted hashing and safe verification."
cwe: [CWE-916, CWE-759]
owasp: [A07:2021]
tags: [passwords, hashing, kdf, argon2, bcrypt]
triggers: ["password hashing", "password storage", "salt", "bcrypt", "argon2"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/916.html
  - https://cwe.mitre.org/data/definitions/759.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Password Storage and Hashing

## Overview
Weak password storage turns a database read into immediate credential compromise because fast hashes can be tested at high volume.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: password hashing, password storage, salt, bcrypt.

## Detection Checklist
1. Confirm passwords use Argon2id, scrypt or bcrypt with unique per-password salts.
2. Check legacy hashes are transparently rehashed on successful login.
3. Verify password comparison uses a constant-time library call.
4. Confirm hashes never appear in logs, responses or traces.

## Safe Verification
- Inspect stored hashes only in a test database you control and confirm algorithm prefix and salt uniqueness.
- Confirm truncated or malformed hashes fail closed without leaking parser details.
- Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts.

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
1. Use Argon2id with tuned memory and iteration parameters or bcrypt at the current work-factor baseline.
2. Rehash on login when parameters change behind one reviewed library.
3. Keep password material out of logs analytics and crash reports.

## CWE and OWASP Mapping
- CWE-916: https://cwe.mitre.org/data/definitions/916.html
- CWE-759: https://cwe.mitre.org/data/definitions/759.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-password-policy-strength`
- `auth-multi-factor-authentication`
