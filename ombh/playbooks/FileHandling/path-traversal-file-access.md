---
id: file-handling-path-traversal-file-access
name: "Path Traversal in File Access"
domain: FileHandling
version: 1
severity: high
description: "Reviews file read and write endpoints that accept path or filename parameters."
cwe: [CWE-22, CWE-23]
owasp: [A05:2021]
tags: [traversal, path, files, access]
triggers: ["path traversal", "directory traversal", "file path parameter", "canonical path"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/22.html
  - https://cwe.mitre.org/data/definitions/23.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Path Traversal in File Access

## Overview
Path parameters that are joined without canonicalization let callers read or overwrite files outside the intended directory.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: path traversal, directory traversal, file path parameter, canonical path.

## Detection Checklist
1. Confirm filenames are mapped from opaque identifiers or validated against a strict allowlist.
2. Check paths are decoded, normalized and verified inside the base directory before open.
3. Verify traversal sequences, absolute paths and null bytes are rejected.
4. Confirm errors do not reveal filesystem layout.

## Safe Verification
- Request a test filename with traversal sequences and encoded variants and confirm rejection or confinement.
- Confirm the resolved path is always within the configured base directory.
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
1. Never concatenate user input into filesystem paths.
2. resolve against a base and verify the prefix.
3. Generate server-side storage keys and store original names as metadata.
4. Restrict process permissions to its data directory.

## CWE and OWASP Mapping
- CWE-22: https://cwe.mitre.org/data/definitions/22.html
- CWE-23: https://cwe.mitre.org/data/definitions/23.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-file-inclusion-prevention`
- `file-handling-zip-archive-safety`
