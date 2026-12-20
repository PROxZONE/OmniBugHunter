---
id: configuration-http-method-restrictions
name: "HTTP Method Restrictions"
domain: Configuration
version: 1
severity: low
description: "Reviews allowed HTTP methods and method override handling per route."
cwe: [CWE-650, CWE-648]
owasp: [A05:2021]
tags: [methods, http, put, delete, options]
triggers: ["http method restriction", "allowlisted verbs", "trace method", "method override"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/650.html
  - https://cwe.mitre.org/data/definitions/648.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# HTTP Method Restrictions

## Overview
Unnecessary verbs and override headers expand the attack surface and can reach unintended handlers.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: http method restriction, allowlisted verbs, trace method, method override.

## Detection Checklist
1. Confirm each route allows only the methods it implements and returns 405 otherwise.
2. Check method override headers and query parameters are disabled unless required.
3. Verify TRACE and tracking methods are disabled at the server.
4. Confirm CORS preflight does not advertise unused methods.

## Safe Verification
- Send OPTIONS and unexpected verbs to test routes and confirm allow headers and status responses match the route contract.
- Confirm override headers are ignored.
- Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files.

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
1. Configure route-level method allowlists and disable method override.
2. Disable TRACE and unused verbs at the proxy.
3. Add method checks to API contract tests.

## CWE and OWASP Mapping
- CWE-650: https://cwe.mitre.org/data/definitions/650.html
- CWE-648: https://cwe.mitre.org/data/definitions/648.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-environment-separation`
- `configuration-dependency-and-framework-config`
