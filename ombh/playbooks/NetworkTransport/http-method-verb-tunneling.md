---
id: network-transport-http-method-verb-tunneling
name: "Method and Verb Tunneling Controls"
domain: NetworkTransport
version: 1
severity: low
description: "Reviews header-based method overrides and proxy verb handling."
cwe: [CWE-650, CWE-444]
owasp: [A02:2021]
tags: [methods, verbs, tunneling, proxy]
triggers: ["verb tunneling", "method override", "x-http-method-override", "proxy methods"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/650.html
  - https://cwe.mitre.org/data/definitions/444.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Method and Verb Tunneling Controls

## Overview
Method override headers and ambiguous verb handling can reach handlers blocked at the front door.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: verb tunneling, method override, x-http-method-override, proxy methods.

## Detection Checklist
1. Confirm method override headers and parameters are disabled or restricted.
2. Check proxies and application servers agree on allowed methods and normalization.
3. Verify CONNECT and TRACE are disabled on public listeners.
4. Confirm WebDAV and extension methods are blocked unless required.

## Safe Verification
- Send override headers with a test request and confirm the original method is enforced.
- Confirm TRACE and unsupported methods return 405 or 403.
- Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control.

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
1. Disable method override and explicitly allowlist methods at edge and app.
2. Normalize requests in one layer before routing.
3. Test method handling as part of proxy configuration review.

## CWE and OWASP Mapping
- CWE-650: https://cwe.mitre.org/data/definitions/650.html
- CWE-444: https://cwe.mitre.org/data/definitions/444.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-host-header-validation`
- `network-transport-request-smuggling-defense`
