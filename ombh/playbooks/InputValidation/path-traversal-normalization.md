---
id: input-validation-path-traversal-normalization
name: "Path Traversal and Canonicalization"
domain: InputValidation
version: 1
severity: high
description: "Reviews filesystem paths built from user input for canonicalization and confinement."
cwe: [CWE-22, CWE-23]
owasp: [A03:2021]
tags: [path, traversal, canonicalization, filesystem]
triggers: ["path traversal", "directory traversal", "canonical path", "file path input"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/22.html
  - https://cwe.mitre.org/data/definitions/23.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# Path Traversal and Canonicalization

## Overview
Encoded separators and traversal sequences escape intended directories when paths are not canonicalized and checked against a base directory.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: path traversal, directory traversal, canonical path, file path input.

## Detection Checklist
1. Confirm user-controlled paths are decoded, normalized and resolved inside a fixed base directory before use.
2. Check allowlists are applied to generated filenames and reject separators and null bytes.
3. Verify archive entries and symlinks cannot escape the extraction root.
4. Confirm storage keys are opaque identifiers rather than raw filenames.

## Safe Verification
- Test with a marker filename containing traversal sequences and encoded variants and confirm it is rejected or confined.
- Confirm a resolved path always starts with the configured base directory.
- Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems.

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
1. Generate storage identifiers server-side and map to display names separately.
2. Resolve and verify paths with a shared safe-path helper.
3. Run workers with filesystem permissions limited to their data directories.

## CWE and OWASP Mapping
- CWE-22: https://cwe.mitre.org/data/definitions/22.html
- CWE-23: https://cwe.mitre.org/data/definitions/23.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-xml-external-entity`
- `input-validation-insecure-deserialization`
