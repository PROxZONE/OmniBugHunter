---
id: authorization-idor-bola
name: "Object-Level Authorization (IDOR/BOLA)"
domain: Authorization
version: 1
severity: high
description: "Reviews object-level authorization on records referenced by client-supplied identifiers."
cwe: [CWE-639, CWE-284]
owasp: [A01:2021]
tags: [idor, bola, object-access, ownership]
triggers: ["idor", "bola", "object authorization", "record ownership"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/639.html
  - https://cwe.mitre.org/data/definitions/284.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# Object-Level Authorization (IDOR/BOLA)

## Overview
Missing per-object ownership checks let one authenticated user read or change another user's records by changing an identifier.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: idor, bola, object authorization, record ownership.

## Detection Checklist
1. Confirm every read, update and delete resolves the object then checks ownership or role server-side.
2. Check identifiers are scoped to the authenticated tenant or user and not trusted from the request body.
3. Verify batch endpoints and nested resources apply the same checks.
4. Confirm deny responses do not differ between missing and forbidden objects.

## Safe Verification
- With two test accounts, request an object owned by account B using account A's session and confirm 403 or 404.
- Confirm list and search endpoints only return objects visible to the caller.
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
1. Derive authorization from the authenticated principal and object relationship in one policy layer.
2. Use unguessable identifiers in addition to authorization checks.
3. Add automated cross-tenant access tests for every resource route.

## CWE and OWASP Mapping
- CWE-639: https://cwe.mitre.org/data/definitions/639.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-function-level-authorization`
- `authorization-tenant-isolation`
