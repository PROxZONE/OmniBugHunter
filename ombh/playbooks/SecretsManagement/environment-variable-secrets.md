---
id: secrets-management-environment-variable-secrets
name: "Environment Variable Secret Handling"
domain: SecretsManagement
version: 1
severity: medium
description: "Reviews how runtime secrets are delivered through environment variables and process configuration."
cwe: [CWE-526, CWE-200]
owasp: [A02:2021]
tags: [env, environment, secrets, config]
triggers: ["environment variable secrets", "env leak", "config secrets", "secret injection"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/526.html
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Environment Variable Secret Handling

## Overview
Environment variables are visible to child processes, crash dumps and diagnostics and should be scoped and handled carefully.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: environment variable secrets, env leak, config secrets, secret injection.

## Detection Checklist
1. Confirm secrets are injected at runtime from a secret manager and not baked into images or config files.
2. Check applications do not dump environment variables in debug endpoints or error reports.
3. Verify child processes and templates do not inherit unnecessary secrets.
4. Confirm environment values are not logged at startup in full.

## Safe Verification
- Inspect a test process environment and confirm only required secrets are present.
- Trigger a startup diagnostic and confirm secrets are masked.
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
1. Inject secrets through a secret manager or workload identity and mount only needed values.
2. Clear secrets from process environment after client initialization where possible.
3. Redact environment values in logs and crash reporting.

## CWE and OWASP Mapping
- CWE-526: https://cwe.mitre.org/data/definitions/526.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-secret-rotation`
- `secrets-management-vault-integration`
