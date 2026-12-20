---
id: network-transport-host-header-validation
name: "Host Header Validation"
domain: NetworkTransport
version: 1
severity: medium
description: "Reviews Host header and forwarded header trust for URL generation and routing."
cwe: [CWE-644, CWE-601]
owasp: [A02:2021]
tags: [host, header, validation, proxy]
triggers: ["host header injection", "host header validation", "password reset host", "proxy trust"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/644.html
  - https://cwe.mitre.org/data/definitions/601.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Host Header Validation

## Overview
Trusting arbitrary Host headers enables cache poisoning, reset link poisoning and routing confusion.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: host header injection, host header validation, password reset host, proxy trust.

## Detection Checklist
1. Confirm the application validates Host against an allowlist of configured domains.
2. Check forwarded host and proto headers are trusted only from known proxies.
3. Verify password reset and email links use configured canonical URLs rather than request host.
4. Confirm virtual host routing rejects unknown hosts.

## Safe Verification
- Send a test request with an unexpected Host header and confirm rejection or safe fallback.
- Confirm generated test links use the configured canonical host.
- Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control.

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
1. Configure allowed hosts explicitly and ignore forwarded headers from untrusted sources.
2. Build absolute URLs from configuration.
3. Reject unknown host headers at the edge.

## CWE and OWASP Mapping
- CWE-644: https://cwe.mitre.org/data/definitions/644.html
- CWE-601: https://cwe.mitre.org/data/definitions/601.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-request-smuggling-defense`
- `network-transport-cipher-suite-review`
