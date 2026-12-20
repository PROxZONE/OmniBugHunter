---
id: cryptography-deprecated-algorithms
name: "Deprecated Algorithms and Protocol Versions"
domain: Cryptography
version: 1
severity: medium
description: "Identifies deprecated hash, cipher and protocol usage in code and configuration."
cwe: [CWE-327, CWE-326]
owasp: [A02:2021]
tags: [legacy, md5, sha1, protocol, deprecation]
triggers: ["deprecated algorithm", "md5", "sha1", "legacy cipher", "protocol version"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/327.html
  - https://cwe.mitre.org/data/definitions/326.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Deprecated Algorithms and Protocol Versions

## Overview
Legacy algorithms no longer provide the intended security margin and are often kept for compatibility without review.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: deprecated algorithm, md5, sha1, legacy cipher.

## Detection Checklist
1. Inventory uses of MD5, SHA-1, DES, RC4, SSL and early TLS across source, certificates and configuration.
2. Check legacy algorithms are limited to non-security checksums with documented exceptions.
3. Verify new code cannot select weak algorithms through configuration.
4. Confirm protocol negotiation cannot downgrade to legacy versions.

## Safe Verification
- Inspect a local build and configuration for algorithm identifiers and confirm only approved values remain.
- Confirm a client cannot negotiate a legacy protocol with a test server.
- Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated.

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
1. Migrate to SHA-256 or stronger for integrity and AEAD ciphers for encryption.
2. Record approved exceptions with owners and expiry dates.
3. Add static checks that flag newly introduced legacy algorithms.

## CWE and OWASP Mapping
- CWE-327: https://cwe.mitre.org/data/definitions/327.html
- CWE-326: https://cwe.mitre.org/data/definitions/326.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-certificate-pinning`
- `cryptography-constant-time-comparison`
