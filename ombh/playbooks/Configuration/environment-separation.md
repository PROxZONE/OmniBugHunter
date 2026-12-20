---
id: configuration-environment-separation
name: "Environment Separation"
domain: Configuration
version: 1
severity: medium
description: "Reviews isolation between development, staging and production environments."
cwe: [CWE-489, CWE-668]
owasp: [A05:2021]
tags: [environments, staging, production, config]
triggers: ["environment separation", "staging access", "production config", "dev data"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/489.html
  - https://cwe.mitre.org/data/definitions/668.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Environment Separation

## Overview
Shared credentials, data and networks between environments let a staging compromise reach production.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: environment separation, staging access, production config, dev data.

## Detection Checklist
1. Confirm each environment has separate credentials, keys, data stores and network boundaries.
2. Check production data is not copied unmasked into lower environments.
3. Verify staging and debug features are not reachable from production.
4. Confirm environment detection is explicit and fails closed when unset.

## Safe Verification
- Compare configuration keys across environments and confirm no shared secrets.
- Confirm a lower-environment credential cannot access production resources.
- Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files.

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
1. Provision environments with separate identity and secrets.
2. Use synthetic or masked data outside production.
3. Enforce environment names in policy and deployment checks.

## CWE and OWASP Mapping
- CWE-489: https://cwe.mitre.org/data/definitions/489.html
- CWE-668: https://cwe.mitre.org/data/definitions/668.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-dependency-and-framework-config`
- `configuration-hardening-baseline-checks`
