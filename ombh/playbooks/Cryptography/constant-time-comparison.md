---
id: cryptography-constant-time-comparison
name: "Timing-Safe Secret Comparison"
domain: Cryptography
version: 1
severity: medium
description: "Reviews comparisons of secrets, tokens and signatures for timing side channels."
cwe: [CWE-208, CWE-697]
owasp: [A02:2021]
tags: [timing, constant-time, comparison, secrets]
triggers: ["timing attack", "constant time compare", "secret comparison", "hmac compare"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/208.html
  - https://cwe.mitre.org/data/definitions/697.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Timing-Safe Secret Comparison

## Overview
Ordinary equality checks can return early on the first differing byte and leak secret material through timing.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: timing attack, constant time compare, secret comparison, hmac compare.

## Detection Checklist
1. Confirm tokens, MACs, API keys and password verifiers use constant-time comparison helpers.
2. Check length differences are handled without branch-dependent secret work.
3. Verify framework helpers are used instead of custom loops.
4. Confirm error responses do not reveal how close a value matched.

## Safe Verification
- Review comparison helpers in source and confirm they call a library constant-time function.
- Confirm invalid-length and invalid-value inputs return indistinguishable responses.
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
1. Use hmac.compare_digest or framework-provided verifiers everywhere secrets are compared.
2. Keep secret comparison in one reviewed utility.
3. Avoid logging comparison details or partial matches.

## CWE and OWASP Mapping
- CWE-208: https://cwe.mitre.org/data/definitions/208.html
- CWE-697: https://cwe.mitre.org/data/definitions/697.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-encryption-at-rest`
- `cryptography-tls-configuration`
