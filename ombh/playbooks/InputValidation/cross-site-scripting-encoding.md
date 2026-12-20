---
id: input-validation-cross-site-scripting-encoding
name: "Cross-Site Scripting and Output Encoding"
domain: InputValidation
version: 1
severity: high
description: "Reviews output encoding by context and handling of rich text input."
cwe: [CWE-79, CWE-83]
owasp: [A03:2021]
tags: [xss, encoding, html, output-escaping]
triggers: ["xss prevention", "output encoding", "html escaping", "context-aware encoding"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/79.html
  - https://cwe.mitre.org/data/definitions/83.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# Cross-Site Scripting and Output Encoding

## Overview
Applying the wrong encoding for an HTML, attribute, script or URL context allows script execution in another user's session.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: xss prevention, output encoding, html escaping, context-aware encoding.

## Detection Checklist
1. Confirm output is encoded according to its final context with auto-escaping template engines enabled.
2. Check rich text is sanitized server-side with an allowlist parser.
3. Verify user input is never inserted into script blocks, event handlers or style attributes without strict handling.
4. Confirm cookies use HttpOnly and a restrictive Content-Security-Policy reduces impact.

## Safe Verification
- Test a local build with harmless marker strings containing angle brackets and quotes and confirm they render as text.
- Confirm the same markers inside URL and attribute contexts are encoded correctly.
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
1. Use context-aware auto-escaping templates and avoid manual string concatenation in HTML.
2. Sanitize stored rich text with a maintained allowlist sanitizer and re-encode on output.
3. Add CSP and HttpOnly cookies as defense in depth.

## CWE and OWASP Mapping
- CWE-79: https://cwe.mitre.org/data/definitions/79.html
- CWE-83: https://cwe.mitre.org/data/definitions/83.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-command-injection-avoidance`
- `input-validation-server-side-template-injection`
