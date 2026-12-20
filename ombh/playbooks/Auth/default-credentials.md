---
id: auth-default-credentials
name: "Default and Hardcoded Credentials"
domain: Auth
version: 1
severity: critical
description: "Reviews systems for default, shared or hardcoded credentials in code, images and configuration."
cwe: [CWE-798, CWE-1392]
owasp: [A07:2021]
tags: [defaults, credentials, bootstrap, admin]
triggers: ["default credentials", "hardcoded password", "bootstrap admin", "initial credentials"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/798.html
  - https://cwe.mitre.org/data/definitions/1392.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Default and Hardcoded Credentials

## Overview
Default and hardcoded credentials are directly reusable by anyone who reads documentation, source or images.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: default credentials, hardcoded password, bootstrap admin, initial credentials.

## Detection Checklist
1. Search source, images and configuration templates for default admin accounts, sample passwords and embedded connection strings.
2. Check first-run setup forces unique credentials and removes bootstrap accounts.
3. Confirm service accounts use short-lived workload identity rather than static passwords.
4. Verify secrets are absent from git history and fork-visible CI variables.

## Safe Verification
- Run a secret scanner over a local checkout and image layers and confirm no matches remain.
- Confirm a fresh deployment refuses to start with placeholder credentials.
- Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: critical.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Remove default accounts and require unique setup credentials with forced rotation.
2. Move credentials to a secret manager or workload identity.
3. Add pre-commit and CI secret scanning with push protection.

## CWE and OWASP Mapping
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- CWE-1392: https://cwe.mitre.org/data/definitions/1392.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-password-storage-hashing`
- `auth-password-policy-strength`
