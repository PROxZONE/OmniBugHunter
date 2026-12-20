---
id: authorization-function-level-authorization
name: "Function-Level Authorization"
domain: Authorization
version: 1
severity: high
description: "Checks that privileged routes and actions enforce authorization server-side."
cwe: [CWE-285, CWE-862]
owasp: [A01:2021]
tags: [role-check, route, endpoint, admin]
triggers: ["function authorization", "missing authorization", "admin endpoint", "route guard"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/285.html
  - https://cwe.mitre.org/data/definitions/862.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# Function-Level Authorization

## Overview
Function-level gaps occur when sensitive routes rely on hidden links or client-side checks instead of server enforcement.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: function authorization, missing authorization, admin endpoint, route guard.

## Detection Checklist
1. Enumerate routes, handlers and background jobs and confirm each declares its required role or permission.
2. Check administrative actions verify authorization inside the handler and not only in UI routing.
3. Verify denied requests return 403 without executing side effects.
4. Confirm mass-assignment cannot set privileged fields.

## Safe Verification
- Call a privileged endpoint with a low-privilege test session and confirm denial with no state change.
- Confirm the same action succeeds for a properly authorized test role.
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
1. Centralize route permissions in a declarative policy and apply it as middleware plus handler check.
2. Deny by default for new routes.
3. Add integration tests for each role and endpoint pair.

## CWE and OWASP Mapping
- CWE-285: https://cwe.mitre.org/data/definitions/285.html
- CWE-862: https://cwe.mitre.org/data/definitions/862.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-tenant-isolation`
- `authorization-rbac-abac-design`
