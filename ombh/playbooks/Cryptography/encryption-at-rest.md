---
id: cryptography-encryption-at-rest
name: "Encryption at Rest"
domain: Cryptography
version: 1
severity: high
description: "Reviews encryption of stored data across databases, volumes, backups and object stores."
cwe: [CWE-311, CWE-312]
owasp: [A02:2021]
tags: [encryption, disk, database, storage]
triggers: ["encryption at rest", "database encryption", "disk encryption", "storage encryption"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/311.html
  - https://cwe.mitre.org/data/definitions/312.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Encryption at Rest

## Overview
Unencrypted stored data exposes records through disk leaks, snapshots, backups and misconfigured storage.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: encryption at rest, database encryption, disk encryption, storage encryption.

## Detection Checklist
1. Confirm databases, volumes, object stores and backups use encryption with managed keys.
2. Check application-level encryption is applied to high-sensitivity fields before storage.
3. Verify key access is separate from data access and audited.
4. Confirm snapshots and replicas inherit encryption settings.

## Safe Verification
- Inspect storage configuration and confirm encryption is enabled for primary and backup copies.
- Confirm a test snapshot cannot be read without the configured key permissions.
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
1. Enable encryption by default on all storage services and enforce at organization policy level.
2. Use separate keys per environment and data classification.
3. Monitor for unencrypted resources and block creation without encryption.

## CWE and OWASP Mapping
- CWE-311: https://cwe.mitre.org/data/definitions/311.html
- CWE-312: https://cwe.mitre.org/data/definitions/312.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-tls-configuration`
- `cryptography-symmetric-encryption-modes`
