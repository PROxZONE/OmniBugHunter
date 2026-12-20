---
id: api-security-rest-api-authorization
name: "REST Endpoint Authorization"
domain: ApiSecurity
version: 1
severity: high
description: "Reviews REST endpoints for method-level and resource-level authorization."
cwe: [CWE-862, CWE-285]
owasp: [A01:2021]
tags: [rest, api, authorization, endpoint]
triggers: ["rest authorization", "api access control", "endpoint permission", "http method"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/862.html
  - https://cwe.mitre.org/data/definitions/285.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# REST Endpoint Authorization

## Overview
REST APIs often check authentication but miss per-method or per-resource authorization.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: rest authorization, api access control, endpoint permission, http method.

## Detection Checklist
1. Confirm each route and HTTP method declares its required permission and enforces it server-side.
2. Check path, query and body identifiers all map to the same authorized resource.
3. Verify bulk and nested routes repeat authorization for every item.
4. Confirm unsupported methods return 405 and are not auto-bound to destructive handlers.

## Safe Verification
- Call every test route with anonymous, basic and admin test sessions and confirm expected allow or deny decisions.
- Confirm denied writes leave state unchanged.
- Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment.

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
1. Generate route permission decorators with deny-by-default fallback.
2. Apply one authorization policy layer across all resources.
3. Add contract tests for each endpoint and role.

## CWE and OWASP Mapping
- CWE-862: https://cwe.mitre.org/data/definitions/862.html
- CWE-285: https://cwe.mitre.org/data/definitions/285.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-api-rate-limiting`
- `api-security-api-versioning-lifecycle`
