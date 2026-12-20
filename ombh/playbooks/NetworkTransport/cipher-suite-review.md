---
id: network-transport-cipher-suite-review
name: "Cipher Suite Review"
domain: NetworkTransport
version: 1
severity: medium
description: "Reviews allowed cryptographic algorithms across TLS and application protocols."
cwe: [CWE-327, CWE-326]
owasp: [A02:2021]
tags: [cipher, crypto, review, tls]
triggers: ["cipher suite review", "weak cipher", "forward secrecy", "crypto policy"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/327.html
  - https://cwe.mitre.org/data/definitions/326.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Cipher Suite Review

## Overview
Allowing legacy or weak cipher suites undermines transport confidentiality even when TLS is enabled.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: cipher suite review, weak cipher, forward secrecy, crypto policy.

## Detection Checklist
1. Confirm only AEAD suites with forward secrecy are enabled on public and internal endpoints.
2. Check key sizes meet policy for RSA, ECDSA and DH parameters.
3. Verify cryptographic policies cover application protocols such as SSH and VPN where used.
4. Confirm legacy exemptions are documented with owners and expiry.

## Safe Verification
- Compare the configured cipher list with the approved policy and report deviations.
- Confirm a weak test cipher is rejected in handshake.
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
1. Apply shared cryptographic policy profiles in infrastructure code.
2. Remove weak algorithms and test handshakes in CI.
3. Review exceptions quarterly.

## CWE and OWASP Mapping
- CWE-327: https://cwe.mitre.org/data/definitions/327.html
- CWE-326: https://cwe.mitre.org/data/definitions/326.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-outbound-egress-filtering`
- `network-transport-tls-version-cipher-policy`
