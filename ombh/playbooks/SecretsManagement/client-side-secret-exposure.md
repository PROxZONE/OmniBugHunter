---
id: secrets-management-client-side-secret-exposure
name: "Client-Side Secret Exposure"
domain: SecretsManagement
version: 1
severity: medium
description: "Reviews frontend and mobile bundles for embedded secrets and sensitive configuration."
cwe: [CWE-200, CWE-215]
owasp: [A02:2021]
tags: [frontend, bundle, secret, mobile]
triggers: ["client secret", "frontend key", "bundle exposure", "mobile secret"]
safe_testing: "Search local checkouts and test configuration for placeholder or test secrets; never print or transmit real secret values."
references:
  - https://cwe.mitre.org/data/definitions/200.html
  - https://cwe.mitre.org/data/definitions/215.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Client-Side Secret Exposure

## Overview
Anything shipped to a browser or mobile app can be extracted and must not contain secret credentials.

## When to Use
- During secure design, code review or threat modeling for SecretsManagement controls.
- When triaging reports or scanner findings related to: client secret, frontend key, bundle exposure, mobile secret.

## Detection Checklist
1. Confirm bundles, source maps and mobile binaries contain no API secret keys or private endpoints.
2. Check third-party keys are restricted by domain, referrer or platform constraints.
3. Verify public configuration contains only identifiers intended for clients.
4. Confirm source maps are excluded or access-controlled in production.

## Safe Verification
- Scan a production build and inspect network configuration for secret-shaped values.
- Confirm keys found are restricted or moved server-side.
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
1. Move secret-bearing calls behind a backend proxy.
2. Use publishable keys with strict platform restrictions and quotas.
3. Audit bundles on each release for secret patterns.

## CWE and OWASP Mapping
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- CWE-215: https://cwe.mitre.org/data/definitions/215.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `secrets-management-git-history-secret-cleanup`
- `secrets-management-secret-access-auditing`
