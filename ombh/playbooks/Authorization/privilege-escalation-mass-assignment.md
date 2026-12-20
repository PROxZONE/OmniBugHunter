---
id: authorization-privilege-escalation-mass-assignment
name: "Mass Assignment and Privilege Escalation"
domain: Authorization
version: 1
severity: high
description: "Reviews request-to-model binding for privileged field exposure and escalation paths."
cwe: [CWE-915, CWE-269]
owasp: [A01:2021]
tags: [mass-assignment, binding, role, escalation]
triggers: ["mass assignment", "over-posting", "privilege escalation", "role binding"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/915.html
  - https://cwe.mitre.org/data/definitions/269.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# Mass Assignment and Privilege Escalation

## Overview
Automatic binding of request fields to models lets users set roles, prices, owner IDs or verification flags.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: mass assignment, over-posting, privilege escalation, role binding.

## Detection Checklist
1. Confirm request schemas allowlist writable fields and reject unknown privileged keys.
2. Check role, owner, balance and verification fields cannot be set by regular users.
3. Verify profile update endpoints re-check session role before applying changes.
4. Confirm no endpoint lets a user edit another user's role or group membership.

## Safe Verification
- Send a profile update with an added role or owner field as a normal test user and confirm it is rejected or ignored.
- Confirm the stored record remains unchanged.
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
1. Bind requests to explicit input schemas with unknown fields rejected.
2. Keep privileged fields in separate admin-only commands.
3. Test each writable model for over-posting on every release.

## CWE and OWASP Mapping
- CWE-915: https://cwe.mitre.org/data/definitions/915.html
- CWE-269: https://cwe.mitre.org/data/definitions/269.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-forced-browsing-admin-routes`
- `authorization-graphql-authorization`
