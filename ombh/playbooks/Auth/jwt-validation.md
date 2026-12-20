---
id: auth-jwt-validation
name: "JWT Signature and Claim Validation"
domain: Auth
version: 1
severity: high
description: "Reviews JWT verification for fixed algorithms, key handling and claim validation."
cwe: [CWE-347, CWE-345]
owasp: [A07:2021]
tags: [jwt, token, signature, claims, key]
triggers: ["jwt validation", "algorithm confusion", "token claims", "jwt signature", "key rotation"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/347.html
  - https://cwe.mitre.org/data/definitions/345.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# JWT Signature and Claim Validation

## Overview
JWT libraries can be misused when the algorithm is taken from the token, keys are not bound to the algorithm or claims are not checked.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: jwt validation, algorithm confusion, token claims, jwt signature.

## Detection Checklist
1. Confirm the verifier pins the expected algorithm and rejects none or unexpected algorithms.
2. Check signing keys are resolved by trusted key ID and public keys are not treated as HMAC secrets.
3. Verify exp, nbf, iat, iss and aud with small skew.
4. Confirm tokens are rejected after logout, password change or key rotation.

## Safe Verification
- Use a token issued to a test account and confirm altered algorithm, signature or expired timestamp is rejected.
- Confirm a token from another audience or issuer is refused.
- Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts.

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
1. Pin allowed algorithms in the verification library and never trust the header algorithm.
2. Validate standard claims and maintain short lifetimes with revocation support.
3. Store signing keys in a managed store and rotate with key IDs.

## CWE and OWASP Mapping
- CWE-347: https://cwe.mitre.org/data/definitions/347.html
- CWE-345: https://cwe.mitre.org/data/definitions/345.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-default-credentials`
- `auth-password-storage-hashing`
