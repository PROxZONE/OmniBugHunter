---
id: cryptography-key-management-lifecycle
name: "Key Management Lifecycle"
domain: Cryptography
version: 1
severity: high
description: "Reviews generation, storage, rotation, revocation and separation of cryptographic keys."
cwe: [CWE-320, CWE-322]
owasp: [A02:2021]
tags: [keys, rotation, kms, lifecycle]
triggers: ["key management", "key rotation", "key storage", "key separation"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/320.html
  - https://cwe.mitre.org/data/definitions/322.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Key Management Lifecycle

## Overview
Poor key lifecycle practices leave long-lived keys exposed and make compromise recovery slow.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: key management, key rotation, key storage, key separation.

## Detection Checklist
1. Confirm keys are generated in a managed store or KMS and never hardcoded in source or images.
2. Check distinct keys per environment, tenant or purpose and documented ownership.
3. Verify rotation schedules and emergency revocation procedures work.
4. Confirm old keys are disabled after rotation and audit logs record key use.

## Safe Verification
- Confirm a test key rotation can be performed without downtime and old ciphertext remains decryptable.
- Confirm a revoked key can no longer sign or decrypt.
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
1. Use a KMS or vault with access policies and audit logging.
2. Keep key versions with ciphertext and rotate on a schedule or after incidents.
3. Separate duties so operators cannot export production keys.

## CWE and OWASP Mapping
- CWE-320: https://cwe.mitre.org/data/definitions/320.html
- CWE-322: https://cwe.mitre.org/data/definitions/322.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-digital-signature-verification`
- `cryptography-deprecated-algorithms`
