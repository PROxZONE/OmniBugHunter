---
id: secrets-management-private-key-protection
name: "Private Key Protection"
domain: SecretsManagement
version: 1
severity: high
description: "Reviews storage, permissions and backup of private keys."
cwe: [CWE-321, CWE-312]
owasp: [A02:2021]
tags: [private-key, pem, encryption, storage]
triggers: ["private key protection", "key storage", "pem permissions", "signing key"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/321.html
  - https://cwe.mitre.org/data/definitions/312.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Private Key Protection

## Overview
Private keys allow impersonation and decryption and need strict access and at-rest protection.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: private key protection, key storage, pem permissions, signing key.

## Detection Checklist
1. Confirm private keys are stored in hardware or managed key services rather than files in repositories.
2. Check any required key files have restricted permissions and encrypted storage.
3. Verify backups and copies of keys are encrypted and access-logged.
4. Confirm passphrases are supplied through secret managers and not command lines.

## Safe Verification
- Inspect a test host and confirm key files are absent from source and world-readable paths.
- Confirm signing operations use the managed key without exporting material.
- Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values.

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
1. Move signing and TLS keys to a managed key service.
2. Restrict filesystem permissions and use encrypted volumes where files are required.
3. Audit key access and rotate after any suspected exposure.

## CWE and OWASP Mapping
- CWE-321: https://cwe.mitre.org/data/definitions/321.html
- CWE-312: https://cwe.mitre.org/data/definitions/312.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-ci-cd-secret-handling`
- `secrets-management-client-side-secret-exposure`
