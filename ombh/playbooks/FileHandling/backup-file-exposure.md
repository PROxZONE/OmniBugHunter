---
id: file-handling-backup-file-exposure
name: "Backup and Source File Exposure"
domain: FileHandling
version: 1
severity: medium
description: "Reviews deployed web roots for backups, archives, dotfiles and source artifacts."
cwe: [CWE-538, CWE-548]
owasp: [A05:2021]
tags: [backup, exposure, source, leaks]
triggers: ["backup file exposure", "source disclosure", "exposed dotfiles", "artifact exposure"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/538.html
  - https://cwe.mitre.org/data/definitions/548.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Backup and Source File Exposure

## Overview
Editor backups, archives and repository metadata in public directories can leak source and credentials.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: backup file exposure, source disclosure, exposed dotfiles, artifact exposure.

## Detection Checklist
1. Confirm backups, archives, database dumps and editor swap files are not deployed to web roots.
2. Check dotfiles, repository metadata and build maps are blocked by the server.
3. Verify deployment artifacts exclude test, development and documentation source where not needed.
4. Confirm public storage lacks old releases and temp files.

## Safe Verification
- Request common backup and metadata paths on a test deployment and confirm 404 or 403.
- Inspect the build artifact listing for unexpected source or backup files.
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
1. Build minimal deployment artifacts and exclude backups and VCS metadata.
2. Block dotfiles and backup extensions at the web server.
3. Scan public roots for exposed artifacts in release checks.

## CWE and OWASP Mapping
- CWE-538: https://cwe.mitre.org/data/definitions/538.html
- CWE-548: https://cwe.mitre.org/data/definitions/548.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-file-upload-validation`
- `file-handling-path-traversal-file-access`
