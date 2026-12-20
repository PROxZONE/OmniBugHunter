---
id: cryptography-certificate-pinning
name: "Certificate Pinning and Trust Anchors"
domain: Cryptography
version: 1
severity: medium
description: "Reviews custom trust stores and certificate pinning strategies."
cwe: [CWE-295, CWE-297]
owasp: [A02:2021]
tags: [pinning, trust-anchor, ca, mobile]
triggers: ["certificate pinning", "trust anchor", "ca bundle", "pinned public key"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/295.html
  - https://cwe.mitre.org/data/definitions/297.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Certificate Pinning and Trust Anchors

## Overview
Custom trust anchors and overly broad pins can either weaken validation or break updates.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: certificate pinning, trust anchor, ca bundle, pinned public key.

## Detection Checklist
1. Confirm custom CA bundles contain only the intended anchors and are shipped with the application.
2. Check pinning uses public key or CA pins with backup pins and expiry review.
3. Verify pinning is not disabled in release builds and has a documented rotation plan.
4. Confirm system and pinned validation are not weakened by debug settings.

## Safe Verification
- Review the trust configuration in a local build and confirm test pins rotate without breaking clients.
- Confirm an untrusted certificate is rejected by the client.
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
1. Prefer platform trust stores where possible and scope custom anchors narrowly.
2. Pin at the CA or key level with at least one backup and monitor expiry.
3. Test certificate rotation before release and document emergency update paths.

## CWE and OWASP Mapping
- CWE-295: https://cwe.mitre.org/data/definitions/295.html
- CWE-297: https://cwe.mitre.org/data/definitions/297.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-constant-time-comparison`
- `cryptography-encryption-at-rest`
