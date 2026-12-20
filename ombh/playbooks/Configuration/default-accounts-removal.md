---
id: configuration-default-accounts-removal
name: "Default Accounts and Sample Content Removal"
domain: Configuration
version: 1
severity: high
description: "Reviews installation defaults for default accounts, sample data and insecure initial state."
cwe: [CWE-1188, CWE-1392]
owasp: [A05:2021]
tags: [defaults, accounts, samples, installation]
triggers: ["default account", "sample content", "initial setup", "installation hardening"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/1188.html
  - https://cwe.mitre.org/data/definitions/1392.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Default Accounts and Sample Content Removal

## Overview
Default accounts and sample apps are well known and often left active after deployment.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: default account, sample content, initial setup, installation hardening.

## Detection Checklist
1. Confirm installation creates no shared default credentials and requires unique admin setup.
2. Check sample apps, demo users and seeded test data are removed in production.
3. Verify first-run setup requires network or local verification and disables itself after completion.
4. Confirm default roles grant least privilege until configured.

## Safe Verification
- Inspect a fresh test install and confirm no default credentials work and sample routes are absent.
- Confirm setup endpoint returns 404 after initialization.
- Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files.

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
1. Remove default accounts and force unique setup through a one-time bootstrap.
2. Disable or require authentication on setup endpoints after completion.
3. Add startup checks that detect sample data in production.

## CWE and OWASP Mapping
- CWE-1188: https://cwe.mitre.org/data/definitions/1188.html
- CWE-1392: https://cwe.mitre.org/data/definitions/1392.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-http-method-restrictions`
- `configuration-environment-separation`
