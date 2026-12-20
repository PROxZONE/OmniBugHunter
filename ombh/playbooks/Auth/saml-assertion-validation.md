---
id: auth-saml-assertion-validation
name: "SAML Assertion Validation"
domain: Auth
version: 1
severity: high
description: "Reviews SAML service provider validation of signatures, conditions and audience."
cwe: [CWE-347, CWE-290]
owasp: [A07:2021]
tags: [saml, sso, assertion, signature]
triggers: ["saml signature", "assertion validation", "xml signature wrapping", "single sign-on"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/347.html
  - https://cwe.mitre.org/data/definitions/290.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# SAML Assertion Validation

## Overview
SAML relies on correct XML signature verification and strict assertion constraints; loose parsing accepts forged or replayed assertions.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: saml signature, assertion validation, xml signature wrapping, single sign-on.

## Detection Checklist
1. Confirm the assertion signature is verified against the configured identity provider certificate before reading fields.
2. Check the signed element is the assertion itself so signature wrapping is rejected.
3. Verify Issuer, Audience, Destination, NotBefore and NotOnOrAfter with small clock skew.
4. Confirm assertion IDs are tracked to prevent replay.

## Safe Verification
- Use a test tenant to confirm tampered and expired assertions are rejected.
- Confirm assertions for another audience or recipient are refused.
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
1. Use a hardened XML parser with signature verification bound to the signed element.
2. Enforce strict audience, recipient and timing checks.
3. Reject unsigned assertions and track consumed assertion IDs until expiry.

## CWE and OWASP Mapping
- CWE-347: https://cwe.mitre.org/data/definitions/347.html
- CWE-290: https://cwe.mitre.org/data/definitions/290.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-jwt-validation`
- `auth-default-credentials`
