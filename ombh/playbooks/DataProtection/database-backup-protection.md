---
id: data-protection-database-backup-protection
name: "Database and Backup Protection"
domain: DataProtection
version: 1
severity: high
description: "Reviews backup encryption, access control and restoration security."
cwe: [CWE-311, CWE-530]
owasp: [A02:2021]
tags: [backup, database, encryption, access]
triggers: ["backup protection", "database dump", "backup exposure", "snapshot access"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/311.html
  - https://cwe.mitre.org/data/definitions/530.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Database and Backup Protection

## Overview
Backups are complete data copies and are often less protected than primary databases.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: backup protection, database dump, backup exposure, snapshot access.

## Detection Checklist
1. Confirm backups and snapshots are encrypted and access is limited to backup service roles.
2. Check backup storage is not publicly accessible and credentials are separate from primary database credentials.
3. Verify restoration procedures are tested and restores go to isolated environments.
4. Confirm backup retention and deletion follow data policy.

## Safe Verification
- Inspect backup configuration and access policies and confirm no public or broad-principal access.
- Confirm restore test uses an isolated test environment with access logging.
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
1. Encrypt backups with dedicated keys and restrict restore permissions.
2. Test restoration regularly and verify integrity.
3. Audit backup access and delete expired copies.

## CWE and OWASP Mapping
- CWE-311: https://cwe.mitre.org/data/definitions/311.html
- CWE-530: https://cwe.mitre.org/data/definitions/530.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-data-export-protection`
- `data-protection-cache-header-sensitivity`
