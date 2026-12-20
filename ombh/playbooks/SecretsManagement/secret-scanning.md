---
id: secrets-management-secret-scanning
name: "Secret Scanning in Repositories"
domain: SecretsManagement
version: 1
severity: high
description: "Reviews secret scanning across source, configuration and history."
cwe: [CWE-798, CWE-540]
owasp: [A02:2021]
tags: [secret-scanning, git, repository, detection]
triggers: ["secret scanning", "leaked key", "credential detection", "pre-commit"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/798.html
  - https://cwe.mitre.org/data/definitions/540.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Secret Scanning in Repositories

## Overview
Committed credentials stay in history even after deletion and are copied into forks and caches.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: secret scanning, leaked key, credential detection, pre-commit.

## Detection Checklist
1. Confirm secret scanning runs on commits, pull requests and full history with push protection.
2. Check findings are triaged quickly and exposed secrets are rotated rather than only deleted.
3. Verify scanner rules cover cloud keys, private keys, tokens and database URLs.
4. Confirm generated files and test fixtures are excluded thoughtfully without hiding real leaks.

## Safe Verification
- Run a secret scanner over a local repository including history and confirm zero live credentials remain.
- Confirm a test placeholder pattern is detected by the configured rules.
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
1. Enable secret scanning and push protection on all repositories.
2. Rotate any confirmed secret immediately and invalidate old values.
3. Review scanner coverage when new credential types are adopted.

## CWE and OWASP Mapping
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- CWE-540: https://cwe.mitre.org/data/definitions/540.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-environment-variable-secrets`
- `secrets-management-secret-rotation`
