---
id: input-validation-header-crlf-injection
name: "Header and CRLF Injection"
domain: InputValidation
version: 1
severity: medium
description: "Reviews response headers, redirects and cookie values for newline injection."
cwe: [CWE-93, CWE-113]
owasp: [A03:2021]
tags: [headers, crlf, redirect, cookies]
triggers: ["crlf injection", "header injection", "response splitting", "log newline"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/93.html
  - https://cwe.mitre.org/data/definitions/113.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# Header and CRLF Injection

## Overview
User input containing carriage returns or newlines in headers can split responses, set cookies or inject additional headers.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: crlf injection, header injection, response splitting, log newline.

## Detection Checklist
1. Confirm header and cookie values reject or strip carriage return, newline and control characters.
2. Check redirect targets and filename headers encode user input.
3. Verify framework header APIs are used instead of raw concatenation.
4. Confirm reverse proxies normalize or reject invalid header characters.

## Safe Verification
- Send a test value containing newline markers in a redirect or download parameter and confirm the server rejects or encodes it.
- Confirm only one response header line is produced.
- Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems.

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
1. Validate header-bound values against strict character allowlists.
2. Use framework helpers for redirects and content disposition.
3. Configure proxies and servers to reject requests with malformed header characters.

## CWE and OWASP Mapping
- CWE-93: https://cwe.mitre.org/data/definitions/93.html
- CWE-113: https://cwe.mitre.org/data/definitions/113.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-sql-injection-parameterization`
- `input-validation-cross-site-scripting-encoding`
