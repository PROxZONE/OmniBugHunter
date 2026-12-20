---
id: api-security-api-error-handling
name: "API Error Handling and Information Leakage"
domain: ApiSecurity
version: 1
severity: medium
description: "Reviews API error responses for safe messages and consistent status codes."
cwe: [CWE-209, CWE-200]
owasp: [A01:2021]
tags: [errors, exception, leakage, api]
triggers: ["api error leakage", "stack trace", "verbose error", "error response"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/209.html
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# API Error Handling and Information Leakage

## Overview
Detailed exceptions, stack traces and database errors reveal internals and may include sensitive values.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: api error leakage, stack trace, verbose error, error response.

## Detection Checklist
1. Confirm production errors return generic messages with a correlation ID only.
2. Check stack traces, SQL fragments, internal hostnames and library versions are suppressed.
3. Verify validation errors do not echo full sensitive input values.
4. Confirm errors are logged server-side with enough context for triage.

## Safe Verification
- Trigger a controlled validation error and a not-found on a test endpoint and inspect the response body and headers.
- Confirm no stack frames or internal paths appear.
- Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment.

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
1. Use a global exception handler that maps errors to safe responses and logs details server-side.
2. Disable debug error pages in production.
3. Redact secrets before logging request context.

## CWE and OWASP Mapping
- CWE-209: https://cwe.mitre.org/data/definitions/209.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-api-inventory-shadow-endpoints`
- `api-security-api-pagination-filtering`
