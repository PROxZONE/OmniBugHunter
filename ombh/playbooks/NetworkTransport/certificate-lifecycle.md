---
id: network-transport-certificate-lifecycle
name: "Certificate Lifecycle Management"
domain: NetworkTransport
version: 1
severity: medium
description: "Reviews certificate issuance, renewal and expiry monitoring."
cwe: [CWE-298, CWE-295]
owasp: [A02:2021]
tags: [certificates, expiry, renewal, lifecycle]
triggers: ["certificate lifecycle", "certificate renewal", "expiry monitoring", "acme"]
safe_testing: "Inspect configuration and test endpoints with a read-only client; confirm handshake rejections against test listeners you control."
references:
  - https://cwe.mitre.org/data/definitions/298.html
  - https://cwe.mitre.org/data/definitions/295.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Certificate Lifecycle Management

## Overview
Expired or stale certificates cause outages and encourage insecure workarounds.

## When to Use
- During secure design, code review or threat modeling for NetworkTransport controls.
- When triaging reports or scanner findings related to: certificate lifecycle, certificate renewal, expiry monitoring, acme.

## Detection Checklist
1. Confirm certificates are issued from managed CAs with automated renewal.
2. Check expiry monitoring alerts before renewal windows and ownership is assigned.
3. Verify private keys are generated and stored securely and old certificates are revoked.
4. Confirm wildcard certificates are limited to necessary scope.

## Safe Verification
- Inspect a test service certificate and confirm automated renewal configuration and expiry alert thresholds.
- Confirm renewal staging succeeds without manual intervention.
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
1. Automate certificate issuance and renewal with health checks.
2. Monitor expiry and renewal failures.
3. Limit wildcard scope and store keys in managed services.

## CWE and OWASP Mapping
- CWE-298: https://cwe.mitre.org/data/definitions/298.html
- CWE-295: https://cwe.mitre.org/data/definitions/295.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `network-transport-internal-service-mutual-tls`
- `network-transport-dns-security-controls`
