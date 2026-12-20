---
id: file-handling-temporary-file-safety
name: "Temporary File Safety"
domain: FileHandling
version: 1
severity: medium
description: "Reviews temporary file creation for predictable names and unsafe permissions."
cwe: [CWE-377, CWE-379]
owasp: [A05:2021]
tags: [temp, files, race, permissions]
triggers: ["temporary file safety", "insecure temp file", "temp directory race", "predictable temp name"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/377.html
  - https://cwe.mitre.org/data/definitions/379.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Temporary File Safety

## Overview
Predictable temp names in shared directories allow races and exposure of sensitive data.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: temporary file safety, insecure temp file, temp directory race, predictable temp name.

## Detection Checklist
1. Confirm temporary files and directories are created with secure random names and restrictive permissions.
2. Check APIs that create temp files atomically are used instead of open with fixed names.
3. Verify temp files are cleaned up on all paths and not served by web servers.
4. Confirm sensitive temp data is encrypted or avoided where possible.

## Safe Verification
- Inspect temp file creation call sites and confirm library functions are used with restrictive defaults.
- Confirm a test temp file is not readable by other users.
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
1. Use the platform secure temporary file creation API inside a private directory.
2. Set cleanup with context managers and startup cleanup for leftovers.
3. Avoid placing sensitive data in world-readable temp locations.

## CWE and OWASP Mapping
- CWE-377: https://cwe.mitre.org/data/definitions/377.html
- CWE-379: https://cwe.mitre.org/data/definitions/379.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-file-permission-hardening`
- `file-handling-download-authorization`
