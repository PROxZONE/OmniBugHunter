---
id: client-side-client-side-route-guards
name: "Client-Side Route Guards"
domain: ClientSide
version: 1
severity: low
description: "Reviews single-page application route guards and UI hiding for security assumptions."
cwe: [CWE-602, CWE-1059]
owasp: [A05:2021]
tags: [spa, route, guards, frontend]
triggers: ["client side route guard", "spa authorization", "frontend route", "hidden ui"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/602.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Client-Side Route Guards

## Overview
Client-side guards improve UX but cannot enforce authorization and hidden UI reveals feature structure.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: client side route guard, spa authorization, frontend route, hidden ui.

## Detection Checklist
1. Confirm every route and action guarded in the UI is also authorized by the server API.
2. Check hidden admin controls do not rely on CSS or feature flags for protection.
3. Verify sensitive data is not shipped to the client for inaccessible views.
4. Confirm route transitions handle expired sessions by re-authenticating.

## Safe Verification
- Call the API behind an admin-only test route with a basic test account and confirm server-side denial.
- Confirm client bundles do not include privileged data.
- Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: low.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Treat the client as untrusted and enforce authorization on the server.
2. Load privileged data only after server authorization.
3. Keep UI guards as usability helpers and test API protections directly.

## CWE and OWASP Mapping
- CWE-602: https://cwe.mitre.org/data/definitions/602.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-frontend-dependency-review`
- `client-side-dom-xss-sinks`
