---
id: input-validation-server-side-template-injection
name: "Template Injection Prevention"
domain: InputValidation
version: 1
severity: high
description: "Reviews template rendering for user-controlled template source and unsafe expressions."
cwe: [CWE-1336, CWE-94]
owasp: [A03:2021]
tags: [template, ssti, rendering, expression]
triggers: ["template injection", "server-side template", "template expression", "user template"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/1336.html
  - https://cwe.mitre.org/data/definitions/94.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# Template Injection Prevention

## Overview
Rendering user input as template source or evaluating expressions exposes server data and execution paths.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: template injection, server-side template, template expression, user template.

## Detection Checklist
1. Confirm user input is passed only as template data and never compiled as template source.
2. Check templates come from trusted files or an allowlisted store with no user edits.
3. Verify sandboxed template engines disable code execution and object access.
4. Confirm error messages do not echo evaluated expressions.

## Safe Verification
- Render a test view with a harmless marker expression as data and confirm it displays literally.
- Confirm a template identifier from user input is rejected unless allowlisted.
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
1. Keep templates in version control and load by fixed names.
2. Separate template data from template definition and escape output by context.
3. Use logic-less templates or a restricted engine where possible.

## CWE and OWASP Mapping
- CWE-1336: https://cwe.mitre.org/data/definitions/1336.html
- CWE-94: https://cwe.mitre.org/data/definitions/94.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-path-traversal-normalization`
- `input-validation-xml-external-entity`
