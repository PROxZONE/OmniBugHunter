---
id: secrets-management-secret-access-auditing
name: "Secret Access Auditing"
domain: SecretsManagement
version: 1
severity: medium
description: "Reviews audit logging and alerting for secret and key access."
cwe: [CWE-778, CWE-522]
owasp: [A02:2021]
tags: [audit, secrets, access, monitoring]
triggers: ["secret access audit", "credential usage log", "vault audit", "secret monitoring"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/778.html
  - https://cwe.mitre.org/data/definitions/522.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Secret Access Auditing

## Overview
Without access logs and alerts, secret misuse is invisible until damage is done.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: secret access audit, credential usage log, vault audit, secret monitoring.

## Detection Checklist
1. Confirm secret manager and KMS access logs record identity, secret, time and outcome.
2. Check alerts exist for unusual access patterns, disabled logging or policy changes.
3. Verify application logs correlate secret use without printing secret values.
4. Confirm audit logs are retained and protected from deletion.

## Safe Verification
- Confirm a test secret read appears in audit logs with the expected identity.
- Confirm log output masks the secret value.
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
1. Enable audit logging at the secret store and cloud provider.
2. Alert on policy changes and anomalous read volume.
3. Retain audit logs according to policy and review access regularly.

## CWE and OWASP Mapping
- CWE-778: https://cwe.mitre.org/data/definitions/778.html
- CWE-522: https://cwe.mitre.org/data/definitions/522.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-secret-scanning`
- `secrets-management-environment-variable-secrets`
