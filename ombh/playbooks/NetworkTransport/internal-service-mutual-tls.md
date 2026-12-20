---
id: network-transport-internal-service-mutual-tls
name: "Internal Service Authentication (mTLS)"
domain: NetworkTransport
version: 1
severity: high
description: "Reviews authentication between internal services and workloads."
cwe: [CWE-306, CWE-319]
owasp: [A02:2021]
tags: [mtls, service, authentication, internal]
triggers: ["mutual tls", "service authentication", "internal zero trust", "workload identity"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/306.html
  - https://cwe.mitre.org/data/definitions/319.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Internal Service Authentication (mTLS)

## Overview
Internal networks are not trusted by default; services need authenticated identities for each call.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: mutual tls, service authentication, internal zero trust, workload identity.

## Detection Checklist
1. Confirm service-to-service calls authenticate with mTLS or signed workload identity tokens.
2. Check services verify caller identity and authorization rather than trusting network location.
3. Verify certificate or token rotation is automated and revocation works.
4. Confirm admin and debug interfaces require the same or stronger authentication.

## Safe Verification
- Inspect a test service configuration and confirm caller identity verification is enabled.
- Confirm a test request without a valid client identity is rejected.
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
1. Use a service mesh or workload identity with automatic rotation and policy.
2. Enforce caller authorization at each service.
3. Remove trust based solely on private network location.

## CWE and OWASP Mapping
- CWE-306: https://cwe.mitre.org/data/definitions/306.html
- CWE-319: https://cwe.mitre.org/data/definitions/319.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-dns-security-controls`
- `network-transport-http-method-verb-tunneling`
