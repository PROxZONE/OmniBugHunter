---
id: secrets-management-secret-rotation
name: "Secret Rotation"
domain: SecretsManagement
version: 1
severity: medium
description: "Reviews rotation schedules, dual-key overlap and emergency rotation for secrets."
cwe: [CWE-320, CWE-798]
owasp: [A02:2021]
tags: [rotation, secrets, lifecycle, keys]
triggers: ["secret rotation", "key rotation", "credential rotation", "rotation schedule"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/320.html
  - https://cwe.mitre.org/data/definitions/798.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Secret Rotation

## Overview
Long-lived secrets widen the impact window of any leak and make emergency response slow.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: secret rotation, key rotation, credential rotation, rotation schedule.

## Detection Checklist
1. Confirm credentials, API keys and encryption keys have defined rotation intervals and owners.
2. Check rotation supports overlap so services keep working during rollout.
3. Verify emergency rotation procedures are documented and tested.
4. Confirm old secrets are revoked after rotation and usage is monitored.

## Safe Verification
- Rotate a test credential with the documented procedure and confirm new value works and old value fails.
- Confirm monitoring detects use of rotated credentials.
- Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values.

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
1. Automate rotation through the secret manager where supported.
2. Use versioned keys with overlap windows and audit logs.
3. Schedule quarterly rotation drills for critical secrets.

## CWE and OWASP Mapping
- CWE-320: https://cwe.mitre.org/data/definitions/320.html
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-vault-integration`
- `secrets-management-hardcoded-api-keys`
