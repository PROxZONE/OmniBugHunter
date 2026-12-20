---
id: api-security-api-pagination-filtering
name: "API Pagination and Filter Abuse"
domain: ApiSecurity
version: 1
severity: medium
description: "Reviews pagination, filtering and sorting for access leaks and abuse."
cwe: [CWE-639, CWE-770]
owasp: [A01:2021]
tags: [pagination, filtering, limits, export]
triggers: ["pagination abuse", "filter query", "offset limit", "data harvesting"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/639.html
  - https://cwe.mitre.org/data/definitions/770.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# API Pagination and Filter Abuse

## Overview
Unbounded page sizes and flexible filters enable mass data collection and sometimes bypass visibility rules.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: pagination abuse, filter query, offset limit, data harvesting.

## Detection Checklist
1. Confirm page size has a maximum and deep pagination is bounded or cursor-based.
2. Check filters and sort fields are allowlisted and cannot reference hidden fields.
3. Verify total counts and error differences do not leak unauthorized data existence.
4. Confirm bulk export endpoints have stricter authorization and audit logging.

## Safe Verification
- Request the maximum page size and confirm server-side caps apply.
- Test a filter on a hidden field and confirm it is rejected or ignored.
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
1. Enforce maximum page size and cursor pagination with stable ordering.
2. Allowlist filterable fields by role and apply the same authorization to filters.
3. Rate limit and audit bulk export operations.

## CWE and OWASP Mapping
- CWE-639: https://cwe.mitre.org/data/definitions/639.html
- CWE-770: https://cwe.mitre.org/data/definitions/770.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-rest-api-authorization`
- `api-security-api-rate-limiting`
