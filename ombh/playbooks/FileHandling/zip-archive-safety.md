---
id: file-handling-zip-archive-safety
name: "Archive Extraction Safety"
domain: FileHandling
version: 1
severity: high
description: "Reviews archive extraction for entry path validation and decompression limits."
cwe: [CWE-22, CWE-409]
owasp: [A05:2021]
tags: [archive, zip, extraction, path]
triggers: ["zip slip", "archive extraction", "zip bomb", "archive path traversal"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/22.html
  - https://cwe.mitre.org/data/definitions/409.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Archive Extraction Safety

## Overview
Archive entries with traversal names or extreme compression ratios can write outside the target directory or exhaust resources.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: zip slip, archive extraction, zip bomb, archive path traversal.

## Detection Checklist
1. Confirm every entry path is canonicalized and verified inside the extraction root before writing.
2. Check absolute paths, symlinks and device entries are rejected.
3. Verify total size, file count and compression ratio limits are enforced.
4. Confirm extraction runs with low privileges and temporary directory isolation.

## Safe Verification
- Extract a test archive with a traversal entry name and confirm rejection before write.
- Confirm an archive with excessive entries hits configured limits.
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
1. Validate entry names and resolved paths against the destination root.
2. Enforce size and count limits and stream extraction carefully.
3. Run extraction in a sandboxed worker with limited filesystem access.

## CWE and OWASP Mapping
- CWE-22: https://cwe.mitre.org/data/definitions/22.html
- CWE-409: https://cwe.mitre.org/data/definitions/409.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-temporary-file-safety`
- `file-handling-file-permission-hardening`
