---
id: input-validation-server-side-request-forgery
name: "SSRF and Outbound Allowlisting"
domain: InputValidation
version: 1
severity: high
description: "Reviews server-side URL fetching for scheme, destination and redirect controls."
cwe: [CWE-918]
owasp: [A03:2021]
tags: [ssrf, outbound, allowlist, fetch]
triggers: ["ssrf", "server-side request forgery", "outbound allowlist", "url fetch"]
safe_testing: "Use harmless marker strings and local test fixtures; confirm encoding and rejection without sending harmful input to live systems."
references:
  - https://cwe.mitre.org/data/definitions/918.html
  - https://owasp.org/Top10/A03_2021-Injection/
---

# SSRF and Outbound Allowlisting

## Overview
Fetching user-supplied URLs lets a server reach internal services and cloud metadata endpoints.

## When to Use
- During secure design, code review or threat modeling for InputValidation controls.
- When triaging reports or scanner findings related to: ssrf, server-side request forgery, outbound allowlist, url fetch.

## Detection Checklist
1. Confirm outbound fetches use an allowlist of approved schemes and destinations where possible.
2. Check resolved IP addresses are validated against private, loopback, link-local and metadata ranges before connecting.
3. Verify redirects are disabled or revalidated at every hop and DNS rebinding is considered.
4. Confirm responses are size-limited and not returned raw to the user.

## Safe Verification
- Fetch a test URL pointing to a local canary listener and confirm it is blocked before connection.
- Confirm a redirect to a blocked address is refused.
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
1. Fetch only from allowlisted destinations or through a dedicated egress proxy.
2. Resolve and validate addresses at connection time and block metadata endpoints.
3. Separate fetchers from internal networks and limit response size and time.

## CWE and OWASP Mapping
- CWE-918: https://cwe.mitre.org/data/definitions/918.html
- OWASP A03:2021 Injection: https://owasp.org/Top10/A03_2021-Injection/

## Related Skills
- `input-validation-header-crlf-injection`
- `input-validation-sql-injection-parameterization`
