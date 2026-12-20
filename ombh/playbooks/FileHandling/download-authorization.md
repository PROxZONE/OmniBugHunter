---
id: file-handling-download-authorization
name: "File Download Authorization"
domain: FileHandling
version: 1
severity: high
description: "Reviews downloads and signed URLs for authorization and lifecycle."
cwe: [CWE-862, CWE-639]
owasp: [A05:2021]
tags: [download, authorization, files, access]
triggers: ["download authorization", "file access control", "private file", "signed url"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/862.html
  - https://cwe.mitre.org/data/definitions/639.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# File Download Authorization

## Overview
Predictable download endpoints or long-lived public links bypass per-user file authorization.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: download authorization, file access control, private file, signed url.

## Detection Checklist
1. Confirm downloads check the caller's authorization for the specific file before streaming or signing.
2. Check signed URLs are short-lived, single-purpose and bound to the file.
3. Verify storage buckets are private and direct listing is disabled.
4. Confirm download events are logged and large or sensitive downloads are monitored.

## Safe Verification
- Use two test accounts and confirm account A cannot download account B's file via API or direct link.
- Confirm an expired test signed URL is rejected.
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
1. Serve files through an authorization check or short-lived signed URLs.
2. Keep buckets private and deny listing.
3. Log and alert on bulk or repeated download access.

## CWE and OWASP Mapping
- CWE-862: https://cwe.mitre.org/data/definitions/862.html
- CWE-639: https://cwe.mitre.org/data/definitions/639.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-content-type-sniffing`
- `file-handling-symlink-following-protection`
