---
id: input-validation-ldap-and-nosql-injection
name: "LDAP and NoSQL Query Injection"
domain: InputValidation
version: 1
severity: high
description: "Reviews LDAP and document-database query construction for operator and filter injection."
cwe: [CWE-90, CWE-943]
owasp: [A03:2021]
tags: [ldap, nosql, mongo, query, injection]
triggers: ["ldap injection", "nosql injection", "query operator injection", "filter injection"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/90.html
  - https://cwe.mitre.org/data/definitions/943.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# LDAP and NoSQL Query Injection

## Overview
Object-valued parameters and string-built filters let clients inject query operators or alter directory filters.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: ldap injection, nosql injection, query operator injection, filter injection.

## Detection Checklist
1. Confirm request parameters are strictly typed so objects and arrays cannot replace scalar filter values.
2. Check LDAP filters escape special characters and use parameterized APIs.
3. Verify NoSQL queries reject operator keys such as dollar-prefixed operators from user input.
4. Confirm authentication lookups bind exact values and do not evaluate user-provided expressions.

## Safe Verification
- Send an object value to a test login or search field and confirm it is rejected as invalid input.
- Confirm a filter-looking string is matched literally.
- Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems.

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
1. Validate and coerce every parameter to expected scalar types at the boundary.
2. Use parameterized LDAP filters and query builders with allowlisted operators.
3. Enforce schema validation on document queries and deny unknown fields.

## CWE and OWASP Mapping
- CWE-90: https://cwe.mitre.org/data/definitions/90.html
- CWE-943: https://cwe.mitre.org/data/definitions/943.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-server-side-request-forgery`
- `input-validation-header-crlf-injection`
