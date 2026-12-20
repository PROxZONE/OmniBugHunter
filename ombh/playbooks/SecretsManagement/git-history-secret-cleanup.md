---
id: secrets-management-git-history-secret-cleanup
name: "Secret Exposure in Git History"
domain: SecretsManagement
version: 1
severity: high
description: "Reviews remediation of secrets committed to git history."
cwe: [CWE-540, CWE-798]
owasp: [A02:2021]
tags: [git-history, rewrite, cleanup, secrets]
triggers: ["git history secrets", "commit history cleanup", "leaked key history", "secret removal"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/540.html
  - https://cwe.mitre.org/data/definitions/798.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Secret Exposure in Git History

## Overview
Removing a secret from the latest commit does not remove it from history, clones or caches.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: git history secrets, commit history cleanup, leaked key history, secret removal.

## Detection Checklist
1. Confirm exposed secrets are rotated and revoked before any history cleanup.
2. Check cleanup plans preserve repository integrity and coordinate with collaborators.
3. Verify mirrors, forks, CI caches and release artifacts are also purged or invalidated.
4. Confirm prevention controls such as push protection are enabled after cleanup.

## Safe Verification
- Confirm a repository history scan finds no live secret values after remediation.
- Confirm the rotated credential is rejected by the target service in a test call.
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
1. Rotate first then rewrite history with a coordinated plan if required.
2. Purge caches, forks and artifacts that may hold old objects.
3. Add push protection and review rules to prevent recurrence.

## CWE and OWASP Mapping
- CWE-540: https://cwe.mitre.org/data/definitions/540.html
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-secret-access-auditing`
- `secrets-management-secret-scanning`
