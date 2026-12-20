---
id: client-side-postmessage-origin-validation
name: "postMessage Origin Validation"
domain: ClientSide
version: 1
severity: medium
description: "Reviews cross-window and iframe messaging for origin and source validation."
cwe: [CWE-345, CWE-346]
owasp: [A05:2021]
tags: [postmessage, origin, iframe, messaging]
triggers: ["postmessage origin", "message event validation", "cross-origin messaging", "iframe messaging"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/345.html
  - https://cwe.mitre.org/data/definitions/346.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# postMessage Origin Validation

## Overview
Message handlers that accept any origin or evaluate message data can be abused by other sites or embedded frames.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: postmessage origin, message event validation, cross-origin messaging, iframe messaging.

## Detection Checklist
1. Confirm message handlers check event.origin against an exact allowlist and verify event.source where relevant.
2. Check message data is treated as untrusted and parsed with schema validation.
3. Verify the parent or child window targetOrigin is specific rather than wildcard.
4. Confirm no eval or script execution of received message content occurs.

## Safe Verification
- Send a test message from an untrusted local origin and confirm it is ignored.
- Confirm a message from the allowed test origin is processed correctly.
- Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users.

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
1. Validate origin and source on every message and use strict targetOrigin values.
2. Use structured messages with schema validation.
3. Avoid embedding untrusted frames or granting them script access.

## CWE and OWASP Mapping
- CWE-345: https://cwe.mitre.org/data/definitions/345.html
- CWE-346: https://cwe.mitre.org/data/definitions/346.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-third-party-tag-governance`
- `client-side-clickjacking-framing`
