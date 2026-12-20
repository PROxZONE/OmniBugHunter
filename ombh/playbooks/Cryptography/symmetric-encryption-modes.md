---
id: cryptography-symmetric-encryption-modes
name: "Symmetric Encryption Modes"
domain: Cryptography
version: 1
severity: high
description: "Reviews symmetric encryption for authenticated modes, unique nonces and key separation."
cwe: [CWE-327, CWE-329]
owasp: [A02:2021]
tags: [aes, encryption, gcm, mode, nonce]
triggers: ["encryption mode", "aes-gcm", "ecb mode", "nonce reuse", "authenticated encryption"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/327.html
  - https://cwe.mitre.org/data/definitions/329.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Symmetric Encryption Modes

## Overview
Unauthenticated modes, static IVs or nonce reuse undermine confidentiality and allow silent tampering.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: encryption mode, aes-gcm, ecb mode, nonce reuse.

## Detection Checklist
1. Confirm authenticated encryption such as AES-GCM or ChaCha20-Poly1305 is used instead of ECB or raw CBC.
2. Check nonces and IVs are unique per key and generated randomly or by a safe counter.
3. Verify keys are separated per purpose and not reused for encryption and MAC.
4. Confirm decryption failures are handled without padding-oracle differences.

## Safe Verification
- Review a local encryption helper and confirm tampered ciphertext is rejected.
- Confirm two encryptions of the same plaintext produce different outputs.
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
1. Use a maintained library with a high-level authenticated encryption API.
2. Generate random 96-bit nonces for GCM with key rotation limits.
3. Store algorithm and key version with ciphertext for safe migration.

## CWE and OWASP Mapping
- CWE-327: https://cwe.mitre.org/data/definitions/327.html
- CWE-329: https://cwe.mitre.org/data/definitions/329.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-password-kdf-selection`
- `cryptography-random-number-generation`
