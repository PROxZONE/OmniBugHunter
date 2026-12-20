---
id: input-validation-command-injection-avoidance
name: "OS Command Injection Avoidance"
domain: InputValidation
version: 1
severity: critical
description: "Reviews process execution for shell invocation and untrusted arguments."
cwe: [CWE-78, CWE-77]
owasp: [A03:2021]
tags: [command, injection, subprocess, shell]
triggers: ["command injection", "shell execution", "subprocess input", "argument injection"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/78.html
  - https://cwe.mitre.org/data/definitions/77.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# OS Command Injection Avoidance

## Overview
Passing user input to a shell or argument list allows additional commands, flags and file operations.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: command injection, shell execution, subprocess input, argument injection.

## Detection Checklist
1. Confirm external programs are called with argument arrays and shell execution disabled.
2. Check every user-controlled argument is validated and passed after a separator when supported.
3. Verify file paths and identifiers never start with a dash where flags are parsed.
4. Confirm executed binaries are resolved from trusted absolute paths.

## Safe Verification
- Review process-spawn call sites and confirm no shell string interpolation exists.
- Confirm a test argument containing separators and redirection characters is passed literally.
- Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: critical.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Replace shell calls with argument-list APIs and use library implementations instead of external tools where possible.
2. Validate and allowlist argument values and normalize paths.
3. Run processes with least privilege and restricted filesystem access.

## CWE and OWASP Mapping
- CWE-78: https://cwe.mitre.org/data/definitions/78.html
- CWE-77: https://cwe.mitre.org/data/definitions/77.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-server-side-template-injection`
- `input-validation-path-traversal-normalization`
