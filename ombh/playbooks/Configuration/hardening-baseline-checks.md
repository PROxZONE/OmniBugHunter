---
id: configuration-hardening-baseline-checks
name: "Hardening Baseline and Drift Checks"
domain: Configuration
version: 1
severity: medium
description: "Reviews automated checks that keep configuration aligned with the hardening baseline."
cwe: [CWE-1059, CWE-16]
owasp: [A05:2021]
tags: [baseline, drift, checks, hardening]
triggers: ["hardening baseline", "configuration drift", "compliance check", "security checklist"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/16.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Hardening Baseline and Drift Checks

## Overview
Manual hardening decays over time as deployments and defaults change.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: hardening baseline, configuration drift, compliance check, security checklist.

## Detection Checklist
1. Confirm automated checks cover headers, TLS, debug flags, cookies, authentication and storage permissions.
2. Check drift findings have owners and are fixed before release.
3. Verify checks run in CI and against deployed environments.
4. Confirm exceptions are documented with expiry dates.

## Safe Verification
- Run the baseline checks against a test deployment and confirm they complete with exit codes and clear findings.
- Confirm a deliberately weakened test setting is detected.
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
1. Codify the baseline as automated checks in CI and scheduled scans.
2. Block releases on high-severity drift.
3. Review exceptions periodically and remove expired ones.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-16: https://cwe.mitre.org/data/definitions/16.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-security-headers`
- `configuration-debug-mode-production`
