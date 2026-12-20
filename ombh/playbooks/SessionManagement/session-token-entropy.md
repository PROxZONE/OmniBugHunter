---
id: session-management-session-token-entropy
name: "Session Token Entropy"
domain: SessionManagement
version: 1
severity: high
description: "Reviews session token generation for cryptographic randomness and adequate length."
cwe: [CWE-330, CWE-331]
owasp: [A07:2021]
tags: [token, entropy, session, random]
triggers: ["session token entropy", "predictable session id", "token length", "random session id"]
safe_testing: "Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions."
references:
  - https://cwe.mitre.org/data/definitions/330.html
  - https://cwe.mitre.org/data/definitions/331.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Session Token Entropy

## Overview
Low-entropy or predictable session identifiers allow guessing or enumeration of active sessions.

## When to Use
- During secure design, code review or threat modeling for SessionManagement controls.
- When triaging reports or scanner findings related to: session token entropy, predictable session id, token length, random session id.

## Detection Checklist
1. Confirm session tokens are generated from a CSPRNG with at least 128 bits of entropy.
2. Check token encoding is URL-safe and contains no user data, timestamps or counters.
3. Verify session identifiers are opaque and mapped server-side.
4. Confirm token comparison and lookup do not leak existence through timing.

## Safe Verification
- Generate sample tokens in a test environment and check length and character distribution.
- Confirm tokens are unique across many rapid creations.
- Use dedicated test sessions and test accounts; verify cookie attributes and invalidation without touching other users' sessions.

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
1. Use a single reviewed token generator based on the platform CSPRNG.
2. Use at least 128 bits of entropy and rotate on authentication events.
3. Store sessions server-side with hashed identifiers where feasible.

## CWE and OWASP Mapping
- CWE-330: https://cwe.mitre.org/data/definitions/330.html
- CWE-331: https://cwe.mitre.org/data/definitions/331.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `session-management-logout-session-invalidation`
- `session-management-csrf-protection`
