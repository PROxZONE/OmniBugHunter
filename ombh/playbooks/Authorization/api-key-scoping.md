---
id: authorization-api-key-scoping
name: "API Key Scoping and Rotation"
domain: Authorization
version: 1
severity: medium
description: "Reviews API key permissions, storage, expiry and rotation workflow."
cwe: [CWE-284, CWE-798]
owasp: [A01:2021]
tags: [api-key, scoping, rotation, credential]
triggers: ["api key scope", "api key rotation", "service credential", "least privilege key"]
safe_testing: "Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment."
references:
  - https://cwe.mitre.org/data/definitions/284.html
  - https://cwe.mitre.org/data/definitions/798.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# API Key Scoping and Rotation

## Overview
API keys often carry broad permissions and never expire, making one leak equivalent to account access.

## When to Use
- During secure design, code review or threat modeling for Authorization controls.
- When triaging reports or scanner findings related to: api key scope, api key rotation, service credential, least privilege key.

## Detection Checklist
1. Confirm keys are scoped to the smallest set of endpoints and resources required.
2. Check keys are stored hashed and displayed only once at creation.
3. Verify expiry, rotation and revocation are supported and used.
4. Confirm keys are never placed in URLs, client bundles or logs.

## Safe Verification
- Create a scoped test key and confirm it is denied on out-of-scope endpoints after revocation.
- Confirm the stored value is a hash and the plaintext cannot be recovered.
- Use seeded test accounts and test objects owned by those accounts; confirm denials and state changes only inside the test environment.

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
1. Issue scoped short-lived keys with per-key rate limits and audit attribution.
2. Support overlapping rotation windows and immediate revocation.
3. Scan repositories and client code for leaked keys and notify owners.

## CWE and OWASP Mapping
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `authorization-authorization-test-matrix`
- `authorization-policy-enforcement-consistency`
