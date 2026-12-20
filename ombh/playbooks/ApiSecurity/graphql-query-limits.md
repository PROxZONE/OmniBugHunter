---
id: api-security-graphql-query-limits
name: "GraphQL Query Depth and Complexity Limits"
domain: ApiSecurity
version: 1
severity: medium
description: "Reviews GraphQL execution limits against expensive and recursive queries."
cwe: [CWE-400, CWE-770]
owasp: [A01:2021]
tags: [graphql, depth, complexity, limits]
triggers: ["graphql depth limit", "query complexity", "batching limit", "resource exhaustion"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/400.html
  - https://cwe.mitre.org/data/definitions/770.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# GraphQL Query Depth and Complexity Limits

## Overview
Deep, aliased or batched GraphQL queries can multiply database work and exhaust server resources.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: graphql depth limit, query complexity, batching limit, resource exhaustion.

## Detection Checklist
1. Confirm maximum query depth, field count and complexity costs are enforced before execution.
2. Check query batching and aliasing respect per-request cost limits.
3. Verify introspection and playground are disabled or restricted in production.
4. Confirm timeouts and persisted queries are used where appropriate.

## Safe Verification
- Submit a deeply nested query to a test environment and confirm it is rejected before execution.
- Confirm a query with many aliases is counted against the complexity budget.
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
1. Enforce depth and cost analysis at the gateway and persist trusted queries.
2. Set timeouts and database query limits as backstops.
3. Monitor expensive query patterns and alert on anomalies.

## CWE and OWASP Mapping
- CWE-400: https://cwe.mitre.org/data/definitions/400.html
- CWE-770: https://cwe.mitre.org/data/definitions/770.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-webhook-signature-verification`
- `api-security-cors-policy`
