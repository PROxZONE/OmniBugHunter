---
id: privacy-compliance-data-retention-deletion
name: "Data Retention and Deletion"
domain: PrivacyCompliance
version: 1
severity: medium
description: "Reviews retention schedules and deletion enforcement including backups."
cwe: [CWE-212, CWE-359]
owasp: [A04:2021]
tags: [retention, deletion, purge, lifecycle]
triggers: ["data retention", "deletion policy", "purge jobs", "data lifecycle"]
safe_testing: "Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data."
references:
  - https://cwe.mitre.org/data/definitions/212.html
  - https://cwe.mitre.org/data/definitions/359.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Data Retention and Deletion

## Overview
Data kept indefinitely increases exposure and complicates deletion commitments.

## When to Use
- During secure design, code review or threat modeling for PrivacyCompliance controls.
- When triaging reports or scanner findings related to: data retention, deletion policy, purge jobs, data lifecycle.

## Detection Checklist
1. Confirm retention periods are defined per data category and enforced by scheduled jobs.
2. Check deletion covers backups, caches, search indexes, logs and vendor copies or documents exceptions.
3. Verify deletion is verified with counts and audit records.
4. Confirm legal holds are applied explicitly and reviewed.

## Safe Verification
- Run a deletion dry-run for a test tenant and confirm counts match expected records without deleting unrelated data.
- Confirm the deleted test record is absent from primary and search stores.
- Use synthetic test records and test accounts; review documentation and configuration without exposing real personal data.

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
1. Automate retention jobs with dry-run and verification reports.
2. Propagate deletion requests to all derived stores and vendors.
3. Document backup deletion timelines and legal-hold exceptions.

## CWE and OWASP Mapping
- CWE-212: https://cwe.mitre.org/data/definitions/212.html
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `privacy-compliance-cookie-consent-compliance`
- `privacy-compliance-third-party-data-sharing`
