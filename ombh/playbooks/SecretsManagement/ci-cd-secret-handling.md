---
id: secrets-management-ci-cd-secret-handling
name: "CI/CD Secret Handling"
domain: SecretsManagement
version: 1
severity: high
description: "Reviews secret handling in CI/CD workflows and deployment jobs."
cwe: [CWE-522, CWE-798]
owasp: [A02:2021]
tags: [ci, cd, secrets, pipeline]
triggers: ["ci secrets", "pipeline credentials", "github actions secrets", "secret masking"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/522.html
  - https://cwe.mitre.org/data/definitions/798.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# CI/CD Secret Handling

## Overview
CI systems hold deployment credentials and often expose them to pull request code or verbose logs.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: ci secrets, pipeline credentials, github actions secrets, secret masking.

## Detection Checklist
1. Confirm secrets are stored as masked repository or environment secrets with least privilege.
2. Check fork and pull request workflows cannot access deployment secrets without approval.
3. Verify logs and artifacts do not contain secrets and masks cover encoded forms.
4. Confirm deployment credentials are scoped per environment and rotated.

## Safe Verification
- Review workflow files for secret usage and confirm no secret is printed or passed to untrusted scripts.
- Confirm a test secret appears masked in job logs.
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
1. Use short-lived OIDC or workload identity instead of long-lived cloud keys.
2. Restrict secret availability with environment protection rules and approvals.
3. Mask secrets and avoid echoing expanded command lines.

## CWE and OWASP Mapping
- CWE-522: https://cwe.mitre.org/data/definitions/522.html
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-client-side-secret-exposure`
- `secrets-management-git-history-secret-cleanup`
