---
id: file-handling-symlink-following-protection
name: "Symlink Following Protection"
domain: FileHandling
version: 1
severity: high
description: "Reviews file operations for symlink traversal in shared or uploadable directories."
cwe: [CWE-59, CWE-61]
owasp: [A05:2021]
tags: [symlink, link, path, filesystem]
triggers: ["symlink following", "link traversal", "symbolic link", "file race"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/59.html
  - https://cwe.mitre.org/data/definitions/61.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Symlink Following Protection

## Overview
Following symlinks in writable directories can redirect file operations to unintended targets.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: symlink following, link traversal, symbolic link, file race.

## Detection Checklist
1. Confirm file operations in shared or user-writable directories do not follow symlinks.
2. Check extracted or uploaded content rejects symlink entries.
3. Verify open operations use no-follow semantics and compare file identity where supported.
4. Confirm privileged jobs do not operate on paths controlled by unprivileged users.

## Safe Verification
- Create a test symlink in a scratch directory pointing to a test target and confirm the operation refuses to follow it.
- Confirm archive entries that are symlinks are rejected.
- Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area.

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
1. Use no-follow open flags and validate resolved paths.
2. Reject symlink entries during upload and archive extraction.
3. Isolate writable directories per service account and restrict traversal.

## CWE and OWASP Mapping
- CWE-59: https://cwe.mitre.org/data/definitions/59.html
- CWE-61: https://cwe.mitre.org/data/definitions/61.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-backup-file-exposure`
- `file-handling-file-upload-validation`
