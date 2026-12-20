---
id: authorization-rbac-abac-design
name: "Role and Attribute Access Control Design"
domain: Authorization
version: 1
severity: high
description: "Reviews role and attribute access control models for clarity and least privilege."
cwe: [CWE-863, CWE-284]
owasp: [A01:2021]
tags: [rbac, abac, roles, policy]
triggers: ["rbac design", "abac policy", "role explosion", "permission model"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/863.html
  - https://cwe.mitre.org/data/definitions/284.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# Role and Attribute Access Control Design

## Overview
Inconsistent role models accumulate overlapping permissions and create paths to unintended access.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: rbac design, abac policy, role explosion, permission model.

## Detection Checklist
1. Confirm roles map to job functions with least privilege and no catch-all admin role shared across teams.
2. Check attribute-based rules are evaluated server-side with trusted attributes.
3. Verify permission changes are audited and reviewable.
4. Confirm default and new-user roles grant minimum access.

## Safe Verification
- Review the role-permission matrix and confirm each role can perform only its intended actions.
- Confirm new accounts receive least-privilege defaults.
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
1. Define roles as code with review and tests for each permission change.
2. Prefer scoped roles over global roles and separate duties for sensitive operations.
3. Audit role assignments and remove unused permissions regularly.

## CWE and OWASP Mapping
- CWE-863: https://cwe.mitre.org/data/definitions/863.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-privilege-escalation-mass-assignment`
- `authorization-forced-browsing-admin-routes`
