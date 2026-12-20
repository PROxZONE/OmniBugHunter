---
id: file-handling-file-upload-validation
name: "File Upload Validation"
domain: FileHandling
version: 1
severity: high
description: "Reviews file upload handling for type validation, storage and serving."
cwe: [CWE-434, CWE-646]
owasp: [A05:2021]
tags: [upload, files, validation, content]
triggers: ["file upload validation", "unrestricted upload", "content type check", "upload storage"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/434.html
  - https://cwe.mitre.org/data/definitions/646.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# File Upload Validation

## Overview
Unrestricted uploads can store executable or script content and lead to server compromise or malware hosting.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: file upload validation, unrestricted upload, content type check, upload storage.

## Detection Checklist
1. Confirm uploads are validated by extension allowlist, detected content type and size limits.
2. Check stored files use generated names and are not placed in executable or web-served paths.
3. Verify images are re-encoded or parsed by a safe library and archives are handled separately.
4. Confirm download is served with Content-Disposition attachment and safe Content-Type.

## Safe Verification
- Upload a test text file renamed with an executable extension and confirm rejection.
- Confirm an accepted test file is stored outside the web root under a random name.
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
1. Allowlist extensions and parse content to confirm the real type.
2. Store outside web root or in object storage with no execution.
3. Serve through an authenticated download handler with safe headers.

## CWE and OWASP Mapping
- CWE-434: https://cwe.mitre.org/data/definitions/434.html
- CWE-646: https://cwe.mitre.org/data/definitions/646.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-path-traversal-file-access`
- `file-handling-file-inclusion-prevention`
