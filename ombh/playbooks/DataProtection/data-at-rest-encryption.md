---
id: data-protection-data-at-rest-encryption
name: "Data at Rest Encryption"
domain: DataProtection
version: 1
severity: high
description: "Reviews encryption of stored data, backups and derived copies."
cwe: [CWE-311, CWE-312]
owasp: [A02:2021]
tags: [at-rest, encryption, storage, backup]
triggers: ["data at rest encryption", "database encryption", "volume encryption", "backup encryption"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/311.html
  - https://cwe.mitre.org/data/definitions/312.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Data at Rest Encryption

## Overview
Stored data must stay protected across disks, snapshots, backups and search indexes.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: data at rest encryption, database encryption, volume encryption, backup encryption.

## Detection Checklist
1. Confirm primary stores, replicas, snapshots and backups use encryption with controlled keys.
2. Check high-sensitivity fields have application-level encryption in addition to storage encryption.
3. Verify key access is separated from data access and audited.
4. Confirm temporary and export files inherit encryption and deletion controls.

## Safe Verification
- Inspect storage and backup settings and confirm encryption is enabled for every copy.
- Confirm test snapshot access requires key permissions.
- Review configuration and sample test data only; mask any personal or secret values before recording evidence.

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
1. Enable encryption by default at the platform level and deny unencrypted resource creation.
2. Use separate keys per environment and classification.
3. Include derived copies and exports in the encryption policy.

## CWE and OWASP Mapping
- CWE-311: https://cwe.mitre.org/data/definitions/311.html
- CWE-312: https://cwe.mitre.org/data/definitions/312.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-response-data-redaction`
- `data-protection-logs-and-analytics-privacy`
