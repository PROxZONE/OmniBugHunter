---
id: configuration-error-page-hardening
name: "Error Page and Stack Trace Hardening"
domain: Configuration
version: 1
severity: medium
description: "Reviews error responses and exception pages for internal details."
cwe: [CWE-209, CWE-200]
owasp: [A05:2021]
tags: [errors, pages, traces, observability]
triggers: ["error page hardening", "stack trace exposure", "verbose errors", "exception pages"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/209.html
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Error Page and Stack Trace Hardening

## Overview
Verbose errors disclose framework versions, file paths, queries and sometimes secrets.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: error page hardening, stack trace exposure, verbose errors, exception pages.

## Detection Checklist
1. Confirm production error pages are generic with correlation IDs and contain no stack traces.
2. Check 404, 403 and 500 responses look consistent and do not reveal existence details.
3. Verify API errors use a stable machine-readable error schema.
4. Confirm static error pages cannot be overridden by user input.

## Safe Verification
- Trigger 400, 403, 404 and 500 responses on a test deployment and confirm no internals appear.
- Confirm correlation IDs link responses to server logs.
- Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files.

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
1. Configure global exception handlers and custom production error pages.
2. Keep detailed logs server-side with redaction.
3. Test error responses in release checks.

## CWE and OWASP Mapping
- CWE-209: https://cwe.mitre.org/data/definitions/209.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-server-banner-version-disclosure`
- `configuration-default-accounts-removal`
