---
id: secrets-management-hardcoded-api-keys
name: "Hardcoded API Key Detection"
domain: SecretsManagement
version: 1
severity: high
description: "Reviews code and configuration for embedded API keys and tokens."
cwe: [CWE-798, CWE-321]
owasp: [A02:2021]
tags: [api-key, hardcoded, secrets, detection]
triggers: ["hardcoded api key", "embedded secret", "key in code", "client secret"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/798.html
  - https://cwe.mitre.org/data/definitions/321.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Hardcoded API Key Detection

## Overview
Hardcoded keys spread through repositories, client bundles and logs and cannot be revoked without rotation.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: hardcoded api key, embedded secret, key in code, client secret.

## Detection Checklist
1. Search source, build outputs, mobile apps and client bundles for key patterns and high-entropy strings.
2. Check keys are not embedded in frontend code or mobile binaries where they can be extracted.
3. Verify backend services use secret managers or environment injection.
4. Confirm keys found in history are rotated and invalidated.

## Safe Verification
- Scan a local build and client bundle and confirm no credentials remain.
- Confirm a test key was revoked after removal from source.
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
1. Replace hardcoded keys with runtime secret retrieval.
2. Use backend proxies for third-party API calls that require secret keys.
3. Add pre-commit and CI checks that block key patterns.

## CWE and OWASP Mapping
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- CWE-321: https://cwe.mitre.org/data/definitions/321.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-private-key-protection`
- `secrets-management-ci-cd-secret-handling`
