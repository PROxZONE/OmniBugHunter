---
id: file-handling-file-inclusion-prevention
name: "Local and Remote File Inclusion Prevention"
domain: FileHandling
version: 1
severity: high
description: "Reviews dynamic includes and template loading that accept user-controlled names."
cwe: [CWE-98, CWE-829]
owasp: [A05:2021]
tags: [inclusion, lfi, rfi, templates]
triggers: ["file inclusion", "local file inclusion", "remote file inclusion", "dynamic include"]
safe_testing: "Use test files and scratch directories you own; confirm rejection and confinement without accessing files outside the test area."
references:
  - https://cwe.mitre.org/data/definitions/98.html
  - https://cwe.mitre.org/data/definitions/829.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Local and Remote File Inclusion Prevention

## Overview
Dynamic include paths influenced by request parameters can load unintended local files or remote content.

## When to Use
- During secure design, code review or threat modeling for FileHandling controls.
- When triaging reports or scanner findings related to: file inclusion, local file inclusion, remote file inclusion, dynamic include.

## Detection Checklist
1. Confirm include and template names come from fixed allowlists or code constants.
2. Check language, module and layout selectors are mapped through an allowlist.
3. Verify remote URL includes are disabled and allow_url_include style settings are off.
4. Confirm uploaded files cannot be included as code.

## Safe Verification
- Send a test selector value outside the allowlist and confirm a safe default or rejection.
- Confirm the include path is derived only from the resolved allowlist.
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
1. Replace dynamic includes with explicit maps from key to module.
2. Disable remote includes in runtime configuration.
3. Keep templates in trusted directories and never include user-uploaded paths.

## CWE and OWASP Mapping
- CWE-98: https://cwe.mitre.org/data/definitions/98.html
- CWE-829: https://cwe.mitre.org/data/definitions/829.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `file-handling-zip-archive-safety`
- `file-handling-temporary-file-safety`
