---
id: business-logic-mass-assignment-business-fields
name: "Business Field Mass Assignment"
domain: BusinessLogic
version: 1
severity: medium
description: "Reviews business objects for writable fields that should be controlled by the system."
cwe: [CWE-915, CWE-840]
owasp: [A04:2021]
tags: [mass-assignment, fields, order, business]
triggers: ["business field binding", "mass assignment", "order fields", "writable fields"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/915.html
  - https://cwe.mitre.org/data/definitions/840.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Business Field Mass Assignment

## Overview
Fields such as status, totals, approval flags or timestamps should not be writable by clients.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: business field binding, mass assignment, order fields, writable fields.

## Detection Checklist
1. Confirm request schemas allowlist only user-editable business fields.
2. Check order status, totals, refund flags and approval markers are set only by server logic.
3. Verify update endpoints merge only permitted fields and preserve server-managed fields.
4. Confirm import and bulk endpoints apply the same field restrictions.

## Safe Verification
- Send a test update including status and total fields and confirm they are ignored or rejected.
- Confirm server-managed fields remain unchanged after the request.
- Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts.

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
1. Use explicit command models for business operations instead of generic updates.
2. Separate internal and external field maps.
3. Assert in tests that protected fields cannot be changed through public APIs.

## CWE and OWASP Mapping
- CWE-915: https://cwe.mitre.org/data/definitions/915.html
- CWE-840: https://cwe.mitre.org/data/definitions/840.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-price-tampering-controls`
- `business-logic-quantity-and-currency-validation`
