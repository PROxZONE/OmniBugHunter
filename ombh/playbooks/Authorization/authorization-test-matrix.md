---
id: authorization-authorization-test-matrix
name: "Authorization Test Matrix"
domain: Authorization
version: 1
severity: medium
description: "Defines a reusable role-by-endpoint authorization test matrix for regression coverage."
cwe: [CWE-284, CWE-1059]
owasp: [A01:2021]
tags: [test-matrix, roles, coverage, regression]
triggers: ["authorization test matrix", "role matrix", "access control tests", "permission coverage"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/284.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# Authorization Test Matrix

## Overview
Access control regressions are common because tests usually cover only the happy path of one role.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: authorization test matrix, role matrix, access control tests, permission coverage.

## Detection Checklist
1. Build a matrix of roles, tenants and endpoints with expected allow or deny results.
2. Check every write endpoint is tested with at least an owner, another user, an admin and an anonymous caller.
3. Verify automated tests assert both status code and absence of state change.
4. Confirm new endpoints cannot merge without a matrix entry.

## Safe Verification
- Run the matrix against a local or staging build with seeded test accounts and confirm all rows pass.
- Confirm failures identify the endpoint, role and expected decision.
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
1. Keep the matrix next to route definitions and generate cases from route metadata.
2. Fail CI on missing entries for new routes.
3. Review denials for information leaks as well as status codes.

## CWE and OWASP Mapping
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-policy-enforcement-consistency`
- `authorization-idor-bola`
