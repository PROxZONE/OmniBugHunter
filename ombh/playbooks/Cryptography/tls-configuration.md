---
id: cryptography-tls-configuration
name: "TLS Configuration and Certificate Validation"
domain: Cryptography
version: 1
severity: high
description: "Reviews TLS server configuration and client certificate validation."
cwe: [CWE-295, CWE-326]
owasp: [A02:2021]
tags: [tls, certificate, validation, https]
triggers: ["tls certificate validation", "hostname verification", "certificate chain", "https config"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/295.html
  - https://cwe.mitre.org/data/definitions/326.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# TLS Configuration and Certificate Validation

## Overview
Disabled verification or weak protocol settings allow interception and man-in-the-middle reading of traffic.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: tls certificate validation, hostname verification, certificate chain, https config.

## Detection Checklist
1. Confirm clients verify the certificate chain, hostname and expiry with verification enabled by default.
2. Check servers disable TLS 1.0 and 1.1 and use strong cipher suites.
3. Verify certificate chains are complete and renewal is automated.
4. Confirm no debug flag disables verification in production builds.

## Safe Verification
- Inspect the serving certificate chain and protocol versions with a read-only client check.
- Confirm a client refuses a test certificate signed by an untrusted test CA.
- Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated.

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
1. Enforce TLS 1.2 or 1.3 with modern cipher suites and HSTS.
2. Validate certificates with the platform trust store and pin only where justified.
3. Automate certificate issuance, renewal and expiry monitoring.

## CWE and OWASP Mapping
- CWE-295: https://cwe.mitre.org/data/definitions/295.html
- CWE-326: https://cwe.mitre.org/data/definitions/326.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-symmetric-encryption-modes`
- `cryptography-password-kdf-selection`
