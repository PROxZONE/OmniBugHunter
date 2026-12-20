---
id: cryptography-digital-signature-verification
name: "Digital Signature Verification"
domain: Cryptography
version: 1
severity: high
description: "Reviews digital signature and MAC verification for algorithm pinning and authenticated content."
cwe: [CWE-347, CWE-345]
owasp: [A02:2021]
tags: [signature, verification, signing, integrity]
triggers: ["signature verification", "sign and verify", "detached signature", "message authentication"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/347.html
  - https://cwe.mitre.org/data/definitions/345.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Digital Signature Verification

## Overview
Verification that trusts attacker-chosen algorithms or verifies the wrong content gives false integrity guarantees.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: signature verification, sign and verify, detached signature, message authentication.

## Detection Checklist
1. Confirm verifiers pin an allowlist of algorithms and reject none or weak legacy options.
2. Check the signature covers canonicalized content and the verified key is trusted for that purpose.
3. Verify failed verification stops processing and returns a generic error.
4. Confirm MAC comparisons use constant-time equality.

## Safe Verification
- Verify a local artifact against a test key and confirm a modified byte or wrong key fails verification.
- Confirm signature metadata cannot redirect key lookup to an untrusted source.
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
1. Use library high-level sign and verify APIs with explicit algorithm policy.
2. Bind key IDs to trusted key stores and rotate signing keys.
3. Verify signatures before parsing untrusted content when possible.

## CWE and OWASP Mapping
- CWE-347: https://cwe.mitre.org/data/definitions/347.html
- CWE-345: https://cwe.mitre.org/data/definitions/345.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-deprecated-algorithms`
- `cryptography-certificate-pinning`
