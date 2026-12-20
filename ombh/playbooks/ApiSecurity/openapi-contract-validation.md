---
id: api-security-openapi-contract-validation
name: "OpenAPI Contract Validation"
domain: ApiSecurity
version: 1
severity: medium
description: "Reviews API schema definitions and runtime validation of requests and responses."
cwe: [CWE-20, CWE-1059]
owasp: [A01:2021]
tags: [openapi, schema, validation, contract]
triggers: ["openapi validation", "request schema", "api contract", "input schema"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/20.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# OpenAPI Contract Validation

## Overview
Undocumented or unvalidated fields create hidden behavior and type confusion between clients and servers.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: openapi validation, request schema, api contract, input schema.

## Detection Checklist
1. Confirm request bodies, query parameters and headers are validated against an explicit schema at runtime.
2. Check additional properties are rejected or handled explicitly.
3. Verify response schemas do not expose internal fields unexpectedly.
4. Confirm documentation matches the deployed routes and auth requirements.

## Safe Verification
- Send a test request with an unknown field and wrong type and confirm schema validation rejects it.
- Compare documented routes with the router inventory.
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
1. Define request and response schemas in one source and enforce them at the boundary.
2. Reject unknown fields for sensitive operations.
3. Generate contract tests from the schema and run them in CI.

## CWE and OWASP Mapping
- CWE-20: https://cwe.mitre.org/data/definitions/20.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-graphql-query-limits`
- `api-security-webhook-signature-verification`
