---
id: api-security-cors-policy
name: "CORS Policy Configuration"
domain: ApiSecurity
version: 1
severity: medium
description: "Reviews cross-origin resource sharing headers and preflight behavior."
cwe: [CWE-942, CWE-346]
owasp: [A01:2021]
tags: [cors, origin, headers, browser]
triggers: ["cors policy", "allowed origin", "cross-origin", "credentials header"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/942.html
  - https://cwe.mitre.org/data/definitions/346.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# CORS Policy Configuration

## Overview
Reflecting arbitrary origins with credentials enabled allows any site to read authenticated responses.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: cors policy, allowed origin, cross-origin, credentials header.

## Detection Checklist
1. Confirm Access-Control-Allow-Origin uses an exact allowlist and never reflects request Origin blindly.
2. Check Access-Control-Allow-Credentials is true only for trusted specific origins.
3. Verify null origin and wildcard with credentials are rejected.
4. Confirm preflight responses cache correctly and only allow needed methods and headers.

## Safe Verification
- Send a request with an untrusted test origin and confirm no allow-origin header is returned.
- Confirm a trusted test origin receives the exact matching header.
- Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment.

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
1. Centralize CORS configuration with an allowlist per environment.
2. Avoid credentials on public APIs and use dedicated tokens if needed.
3. Test CORS settings as part of deployment checks.

## CWE and OWASP Mapping
- CWE-942: https://cwe.mitre.org/data/definitions/942.html
- CWE-346: https://cwe.mitre.org/data/definitions/346.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-api-error-handling`
- `api-security-api-inventory-shadow-endpoints`
