---
id: api-security-webhook-signature-verification
name: "Webhook Signature Verification"
domain: ApiSecurity
version: 1
severity: high
description: "Reviews inbound and outbound webhook authentication, replay protection and secret handling."
cwe: [CWE-347, CWE-345]
owasp: [A01:2021]
tags: [webhook, signature, hmac, verification]
triggers: ["webhook signature", "hmac verification", "callback authentication", "replay protection"]
safe_testing: "Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment."
references:
  - https://cwe.mitre.org/data/definitions/347.html
  - https://cwe.mitre.org/data/definitions/345.html
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
---

# Webhook Signature Verification

## Overview
Unsigned or replayable webhooks let anyone post fake events or cause duplicate processing.

## When to Use
- During secure design, code review or threat modeling for ApiSecurity controls.
- When triaging reports or scanner findings related to: webhook signature, hmac verification, callback authentication, replay protection.

## Detection Checklist
1. Confirm inbound webhooks verify an HMAC signature over the raw body with constant-time comparison.
2. Check timestamp or nonce validation prevents replay and the signature covers the timestamp.
3. Verify webhook secrets are per-endpoint, rotatable and not shared across environments.
4. Confirm outbound webhooks are signed and retries do not duplicate side effects.

## Safe Verification
- Send a test webhook with a valid signature and confirm success then modify one byte and confirm rejection.
- Confirm an old timestamp is rejected.
- Use documented endpoints with dedicated test credentials and bounded request counts; confirm denials and limits in a test environment.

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
1. Sign raw request bodies with HMAC-SHA256 and include a timestamp in the signed content.
2. Verify signatures before parsing and process idempotently by event ID.
3. Rotate secrets with overlapping validity and alert on verification failures.

## CWE and OWASP Mapping
- CWE-347: https://cwe.mitre.org/data/definitions/347.html
- CWE-345: https://cwe.mitre.org/data/definitions/345.html
- OWASP A01:2021 Broken Access Control: https://owasp.org/Top10/A01_2021-Broken_Access_Control/

## Related Skills
- `api-security-cors-policy`
- `api-security-api-error-handling`
