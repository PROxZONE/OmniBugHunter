---
id: file-handling-content-type-sniffing
name: "Content-Type and Disposition Handling"
domain: FileHandling
version: 1
severity: medium
description: "Reviews Content-Type, Content-Disposition and X-Content-Type-Options for served files."
cwe: [CWE-436, CWE-79]
owasp: [A05:2021]
tags: [content-type, disposition, sniffing, files]
triggers: ["content type sniffing", "content disposition", "inline file", "mime type"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/436.html
  - https://cwe.mitre.org/data/definitions/79.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Content-Type and Disposition Handling

## Overview
Browsers can sniff file types and execute uploaded content as HTML or script when headers are missing or wrong.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: content type sniffing, content disposition, inline file, mime type.

## Detection Checklist
1. Confirm X-Content-Type-Options nosniff is set on all responses.
2. Check user-uploaded files are served with Content-Disposition attachment and a fixed safe Content-Type.
3. Verify inline display is only allowed for validated image or document types.
4. Confirm SVG and HTML uploads are treated as untrusted and isolated.

## Safe Verification
- Fetch a test uploaded file and confirm nosniff, attachment disposition and expected Content-Type headers.
- Confirm an HTML test file is not rendered inline.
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
1. Set nosniff globally and attachment disposition for user content.
2. Serve untrusted files from a separate sandboxed origin or domain.
3. Re-encode images and sanitize documents before serving.

## CWE and OWASP Mapping
- CWE-436: https://cwe.mitre.org/data/definitions/436.html
- CWE-79: https://cwe.mitre.org/data/definitions/79.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-symlink-following-protection`
- `file-handling-backup-file-exposure`
