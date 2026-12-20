---
id: authorization-forced-browsing-admin-routes
name: "Forced Browsing and Route Protection"
domain: Authorization
version: 1
severity: medium
description: "Checks for sensitive pages and static assets reachable without authorization."
cwe: [CWE-425, CWE-862]
owasp: [A01:2021]
tags: [forced-browsing, hidden, admin, route]
triggers: ["forced browsing", "hidden admin page", "unprotected route", "direct url"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/425.html
  - https://cwe.mitre.org/data/definitions/862.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# Forced Browsing and Route Protection

## Overview
Reliance on hidden URLs or navigation state leaves administrative and staging pages directly reachable.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: forced browsing, hidden admin page, unprotected route, direct url.

## Detection Checklist
1. Review router tables, static directories and framework debug routes for pages lacking an authorization guard.
2. Check API documentation, metrics and health endpoints require appropriate access.
3. Verify directory listings and backup files are disabled at the web server.
4. Confirm client-side route guards are backed by server authorization.

## Safe Verification
- Request administrative and internal paths with an unauthenticated and a low-privilege session and confirm denial.
- Confirm responses do not include sensitive content in error bodies.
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
1. Apply authentication and authorization at the router and reverse proxy for every non-public route.
2. Deny access to backups, source maps and internal tooling by default.
3. Include route inventory tests in CI.

## CWE and OWASP Mapping
- CWE-425: https://cwe.mitre.org/data/definitions/425.html
- CWE-862: https://cwe.mitre.org/data/definitions/862.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-graphql-authorization`
- `authorization-api-key-scoping`
