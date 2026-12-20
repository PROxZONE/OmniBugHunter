---
id: secrets-management-vault-integration
name: "Centralized Secret Vault Usage"
domain: SecretsManagement
version: 1
severity: medium
description: "Reviews adoption and configuration of a central secret store."
cwe: [CWE-798, CWE-522]
owasp: [A02:2021]
tags: [vault, secrets-manager, storage, policy]
triggers: ["secret vault", "secrets manager", "centralized secrets", "secret access policy"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/798.html
  - https://cwe.mitre.org/data/definitions/522.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Centralized Secret Vault Usage

## Overview
Centralized secret stores with scoped policies and audit logs reduce secret sprawl and improve revocation.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: secret vault, secrets manager, centralized secrets, secret access policy.

## Detection Checklist
1. Confirm applications fetch secrets at runtime using workload identity and short-lived tokens.
2. Check vault policies grant least privilege per service and environment.
3. Verify audit logging is enabled and monitored for unusual access.
4. Confirm local development uses separate non-production secrets.

## Safe Verification
- Test that an application identity can read only its allowed secret paths.
- Confirm vault audit logs record the test read with identity and time.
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
1. Use dynamic short-lived credentials where the vault supports them.
2. Scope policies by path, environment and service.
3. Monitor and alert on unusual secret read patterns.

## CWE and OWASP Mapping
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- CWE-522: https://cwe.mitre.org/data/definitions/522.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-hardcoded-api-keys`
- `secrets-management-private-key-protection`
