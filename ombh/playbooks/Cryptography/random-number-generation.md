---
id: cryptography-random-number-generation
name: "Secure Random Number Generation"
domain: Cryptography
version: 1
severity: high
description: "Reviews token, nonce and identifier generation for cryptographic randomness."
cwe: [CWE-330, CWE-338]
owasp: [A02:2021]
tags: [randomness, prng, token, nonce]
triggers: ["secure random", "predictable token", "prng seed", "random identifier"]
safe_testing: "Inspect configuration, source and certificates in test environments; validate rejections with test certificates or test keys you generated."
references:
  - https://cwe.mitre.org/data/definitions/330.html
  - https://cwe.mitre.org/data/definitions/338.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Secure Random Number Generation

## Overview
Non-cryptographic generators produce predictable tokens, reset codes and identifiers that can be guessed.

## When to Use
- During secure design, code review or threat modeling for Cryptography controls.
- When triaging reports or scanner findings related to: secure random, predictable token, prng seed, random identifier.

## Detection Checklist
1. Confirm secrets, session tokens, API keys and reset codes use the operating system CSPRNG.
2. Check identifiers that must be unguessable are not timestamps, counters or sequential values.
3. Verify no custom seeding from time or user input exists.
4. Confirm tokens have at least 128 bits of entropy before encoding.

## Safe Verification
- Generate a sample of tokens in a test environment and confirm length, encoding and absence of obvious patterns.
- Confirm tokens are not derived from predictable request data.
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
1. Use the platform cryptographic random source through one shared helper.
2. Request at least 128 bits of entropy for bearer tokens and 64 bits for short-lived codes with rate limits.
3. Never use math.random or equivalent for security values.

## CWE and OWASP Mapping
- CWE-330: https://cwe.mitre.org/data/definitions/330.html
- CWE-338: https://cwe.mitre.org/data/definitions/338.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `cryptography-key-management-lifecycle`
- `cryptography-digital-signature-verification`
