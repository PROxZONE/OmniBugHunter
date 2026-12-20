---
id: network-transport-tls-version-cipher-policy
name: "TLS Version and Cipher Policy"
domain: NetworkTransport
version: 1
severity: high
description: "Reviews TLS protocol versions and cipher suites on servers and internal services."
cwe: [CWE-326, CWE-327]
owasp: [A02:2021]
tags: [tls, ciphers, version, policy]
triggers: ["tls version", "cipher suite policy", "tls 1.2", "tls 1.3"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/326.html
  - https://cwe.mitre.org/data/definitions/327.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# TLS Version and Cipher Policy

## Overview
Legacy protocol versions and weak ciphers enable downgrade and cryptographic attacks on traffic.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: tls version, cipher suite policy, tls 1.2, tls 1.3.

## Detection Checklist
1. Confirm TLS 1.2 and 1.3 are supported with 1.0 and 1.1 disabled.
2. Check cipher suites use AEAD and forward secrecy with weak or export suites removed.
3. Verify key exchange and signature algorithms meet current policy.
4. Confirm the same policy applies to internal load balancers and service endpoints.

## Safe Verification
- Inspect the negotiated protocol and cipher against a test server and confirm only approved values are offered.
- Confirm a test client limited to a legacy version is rejected.
- Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control.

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
1. Configure a modern TLS policy in shared server profiles and infrastructure code.
2. Disable legacy versions at the edge and in services.
3. Scan TLS configuration on a schedule and block weak settings.

## CWE and OWASP Mapping
- CWE-326: https://cwe.mitre.org/data/definitions/326.html
- CWE-327: https://cwe.mitre.org/data/definitions/327.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-hsts-enforcement`
- `network-transport-certificate-lifecycle`
