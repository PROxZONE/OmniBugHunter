---
id: authorization-policy-enforcement-consistency
name: "Centralized Policy Enforcement"
domain: Authorization
version: 1
severity: medium
description: "Reviews whether authorization decisions are centralized and consistent across entry points."
cwe: [CWE-863, CWE-284]
owasp: [A01:2021]
tags: [policy, middleware, consistency, central]
triggers: ["centralized authorization", "policy middleware", "permission consistency", "enforcement point"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/863.html
  - https://cwe.mitre.org/data/definitions/284.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# Centralized Policy Enforcement

## Overview
Duplicated checks across handlers drift apart and leave endpoints with weaker or missing enforcement.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: centralized authorization, policy middleware, permission consistency, enforcement point.

## Detection Checklist
1. Confirm one policy component evaluates permissions and is called by REST, GraphQL, jobs and streaming handlers.
2. Check client and server use the same rule definitions or server remains authoritative.
3. Verify caching of decisions is bounded and invalidated on role change.
4. Confirm policy errors fail closed.

## Safe Verification
- Compare decisions for the same user and action across entry points and confirm identical outcomes.
- Confirm a policy evaluation error denies access rather than allowing it.
- Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment.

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
1. Implement a single policy engine or middleware with deny-by-default behavior.
2. Invalidate decision caches when permissions change.
3. Test policy rules directly and through each entry point.

## CWE and OWASP Mapping
- CWE-863: https://cwe.mitre.org/data/definitions/863.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-idor-bola`
- `authorization-function-level-authorization`
