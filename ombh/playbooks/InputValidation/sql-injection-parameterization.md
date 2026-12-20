---
id: input-validation-sql-injection-parameterization
name: "SQL Injection and Parameterized Queries"
domain: InputValidation
version: 1
severity: critical
description: "Reviews database access for parameterized queries and safe dynamic identifiers."
cwe: [CWE-89]
owasp: [A03:2021]
tags: [sql, injection, orm, prepared-statements]
triggers: ["sql injection", "parameterized query", "orm query", "dynamic sql"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/89.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# SQL Injection and Parameterized Queries

## Overview
String-built SQL lets untrusted input change query structure and read or modify arbitrary data.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: sql injection, parameterized query, orm query, dynamic sql.

## Detection Checklist
1. Confirm all values use bound parameters or ORM parameter binding instead of string concatenation.
2. Check sort columns, table names and filters use allowlists when concatenation is unavoidable.
3. Verify stored procedures and raw fragments do not embed user input.
4. Confirm database errors are not returned to clients.

## Safe Verification
- Review generated queries in tests and confirm user input appears only as bound values.
- Confirm a quote and comment marker in a test field is treated as literal text.
- Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: critical.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Use prepared statements and a query builder for all data access.
2. Allowlist dynamic identifiers and reject unknown sort or filter names.
3. Run static analysis that flags string-formatted SQL and test with reserved characters.

## CWE and OWASP Mapping
- CWE-89: https://cwe.mitre.org/data/definitions/89.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-cross-site-scripting-encoding`
- `input-validation-command-injection-avoidance`
