---
id: authorization-graphql-authorization
name: "GraphQL Field and Resolver Authorization"
domain: Authorization
version: 1
severity: high
description: "Reviews GraphQL schema and resolvers for field-level authorization and query abuse."
cwe: [CWE-862, CWE-285]
owasp: [A01:2021]
tags: [graphql, resolver, field, introspection]
triggers: ["graphql authorization", "resolver permission", "field-level access", "batching"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/862.html
  - https://cwe.mitre.org/data/definitions/285.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# GraphQL Field and Resolver Authorization

## Overview
GraphQL exposes a single endpoint where every field and resolver must enforce its own authorization and limits.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: graphql authorization, resolver permission, field-level access, batching.

## Detection Checklist
1. Confirm each resolver checks authorization for the object and field it returns.
2. Check nested traversal cannot read fields hidden from the current role.
3. Verify introspection and playground are disabled or restricted in production.
4. Confirm query depth, complexity and batching limits are enforced.

## Safe Verification
- Query a field with a low-privilege test session and confirm denial or null without data.
- Confirm aliased and batched queries cannot multiply access or bypass limits.
- Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment.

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
1. Authorize inside resolvers using the same policy layer as REST and avoid trusting parent-object checks.
2. Enforce depth, cost and batch limits at the gateway.
3. Disable introspection and debug tools in production by default.

## CWE and OWASP Mapping
- CWE-862: https://cwe.mitre.org/data/definitions/862.html
- CWE-285: https://cwe.mitre.org/data/definitions/285.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-api-key-scoping`
- `authorization-authorization-test-matrix`
