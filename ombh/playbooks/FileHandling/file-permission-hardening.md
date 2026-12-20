---
id: file-handling-file-permission-hardening
name: "File Permission Hardening"
domain: FileHandling
version: 1
severity: medium
description: "Reviews filesystem permissions for configuration, data, keys and uploads."
cwe: [CWE-732, CWE-276]
owasp: [A05:2021]
tags: [permissions, chmod, umask, files]
triggers: ["file permissions", "world readable", "insecure default permissions", "umask"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/732.html
  - https://cwe.mitre.org/data/definitions/276.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# File Permission Hardening

## Overview
Overly permissive file modes expose secrets and allow tampering by other local accounts.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: file permissions, world readable, insecure default permissions, umask.

## Detection Checklist
1. Confirm sensitive files are readable only by their service account and not world-readable.
2. Check default umask creates restrictive modes for new files and directories.
3. Verify executable bits are limited to required scripts and binaries.
4. Confirm permissions are verified at startup or deployment and drift is monitored.

## Safe Verification
- Inspect permissions on configuration, key and data files in a test deployment and confirm no world access.
- Confirm new test files inherit restrictive modes.
- Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area.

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
1. Set explicit ownership and modes during deployment and use a restrictive umask.
2. Run services under dedicated least-privilege accounts.
3. Check permissions in startup validation and infrastructure policy.

## CWE and OWASP Mapping
- CWE-732: https://cwe.mitre.org/data/definitions/732.html
- CWE-276: https://cwe.mitre.org/data/definitions/276.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-download-authorization`
- `file-handling-content-type-sniffing`
