---
id: cryptography-password-kdf-selection
name: "Password KDF Selection"
domain: Cryptography
version: 1
severity: high
description: "Reviews key derivation function choice and parameter tuning for password material."
cwe: [CWE-916, CWE-328]
owasp: [A02:2021]
tags: [kdf, hashing, scrypt, argon2, bcrypt]
triggers: ["password kdf", "key derivation", "scrypt", "argon2id", "work factor"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/916.html
  - https://cwe.mitre.org/data/definitions/328.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Password KDF Selection

## Overview
Fast hashes or outdated work factors let offline guessing recover passwords from stolen hashes quickly.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: password kdf, key derivation, scrypt, argon2id.

## Detection Checklist
1. Confirm a memory-hard KDF such as Argon2id or scrypt is used with parameters benchmarked on current hardware.
2. Check bcrypt work factors and input length handling follow library guidance.
3. Verify peppers or keys are stored in a managed secret store and not in the database.
4. Confirm parameter upgrades trigger rehash on next login.

## Safe Verification
- Measure login hash duration in a test environment and confirm it matches the documented target range.
- Confirm stored hashes include algorithm and parameters for upgrades.
- Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated.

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
1. Benchmark KDF parameters to a consistent target latency and raise them over time.
2. Keep secrets in a managed store with rotation.
3. Avoid homegrown KDF constructions or hash chains.

## CWE and OWASP Mapping
- CWE-916: https://cwe.mitre.org/data/definitions/916.html
- CWE-328: https://cwe.mitre.org/data/definitions/328.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-random-number-generation`
- `cryptography-key-management-lifecycle`
