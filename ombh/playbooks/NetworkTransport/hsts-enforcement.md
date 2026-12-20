---
id: network-transport-hsts-enforcement
name: "HSTS Enforcement"
domain: NetworkTransport
version: 1
severity: medium
description: "Reviews HTTPS redirects and Strict-Transport-Security policy."
cwe: [CWE-319, CWE-523]
owasp: [A02:2021]
tags: [hsts, https, headers, redirect]
triggers: ["hsts", "strict transport security", "https upgrade", "plaintext redirect"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/319.html
  - https://cwe.mitre.org/data/definitions/523.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# HSTS Enforcement

## Overview
Without HSTS, browsers may send the first request over plaintext and allow downgrade attacks.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: hsts, strict transport security, https upgrade, plaintext redirect.

## Detection Checklist
1. Confirm HTTP requests redirect to the same HTTPS host and path.
2. Check Strict-Transport-Security is set on HTTPS responses with adequate max-age and includeSubDomains only where all subdomains support TLS.
3. Verify preload is considered only when the domain meets requirements.
4. Confirm HSTS headers are not stripped by proxies.

## Safe Verification
- Fetch a test HTTP request and confirm redirect to HTTPS.
- Confirm HTTPS responses include the expected HSTS header.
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
1. Redirect all HTTP traffic to HTTPS at the edge and set HSTS on every HTTPS response.
2. Verify all subdomains support TLS before including them.
3. Monitor header presence in deployment checks.

## CWE and OWASP Mapping
- CWE-319: https://cwe.mitre.org/data/definitions/319.html
- CWE-523: https://cwe.mitre.org/data/definitions/523.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-certificate-lifecycle`
- `network-transport-internal-service-mutual-tls`
