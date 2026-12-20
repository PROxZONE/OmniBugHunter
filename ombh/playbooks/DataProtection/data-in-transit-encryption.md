---
id: data-protection-data-in-transit-encryption
name: "Data in Transit Encryption"
domain: DataProtection
version: 1
severity: high
description: "Reviews encryption of data moving between clients, services and third parties."
cwe: [CWE-319, CWE-326]
owasp: [A02:2021]
tags: [transit, tls, encryption, network]
triggers: ["data in transit", "tls everywhere", "plaintext transport", "internal encryption"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/319.html
  - https://cwe.mitre.org/data/definitions/326.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Data in Transit Encryption

## Overview
Plaintext internal or external transport exposes credentials and data to interception on shared networks.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: data in transit, tls everywhere, plaintext transport, internal encryption.

## Detection Checklist
1. Confirm external and internal service calls use TLS with certificate validation.
2. Check database, cache and message queue connections enable TLS with authentication.
3. Verify file transfers and webhooks use HTTPS only.
4. Confirm legacy plaintext endpoints are disabled or redirected.

## Safe Verification
- Inspect a deployment configuration and confirm no plaintext listeners or disabled TLS flags remain.
- Confirm a test client rejects an untrusted certificate.
- Review configuration and sample test data only; mask any personal or secret values before recording evidence.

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
1. Enforce TLS by default in client libraries and service mesh configuration.
2. Disable plaintext protocols and block their ports.
3. Monitor certificate and TLS configuration drift.

## CWE and OWASP Mapping
- CWE-319: https://cwe.mitre.org/data/definitions/319.html
- CWE-326: https://cwe.mitre.org/data/definitions/326.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-data-at-rest-encryption`
- `data-protection-response-data-redaction`
