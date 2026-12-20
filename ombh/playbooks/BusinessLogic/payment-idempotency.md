---
id: business-logic-payment-idempotency
name: "Payment Idempotency and Replay Prevention"
domain: BusinessLogic
version: 1
severity: high
description: "Reviews payment and refund operations for duplicate processing and replay."
cwe: [CWE-837, CWE-362]
owasp: [A04:2021]
tags: [payment, idempotency, replay, order]
triggers: ["payment idempotency", "replay payment", "duplicate charge", "idempotency key"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/837.html
  - https://cwe.mitre.org/data/definitions/362.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Payment Idempotency and Replay Prevention

## Overview
Retried or replayed payment requests can create duplicate charges, credits or refunds.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: payment idempotency, replay payment, duplicate charge, idempotency key.

## Detection Checklist
1. Confirm checkout and refund operations require and honor idempotency keys bound to the account and order.
2. Check payment provider webhooks are verified and processed idempotently by event ID.
3. Verify order state transitions prevent reprocessing completed payments.
4. Confirm replays of old signed requests fail due to freshness checks.

## Safe Verification
- Submit the same test idempotency key twice and confirm one charge and identical response.
- Replay a test webhook and confirm no duplicate state change.
- Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts.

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
1. Store idempotency keys with request hash and result in a transaction.
2. Deduplicate webhook events by provider event ID.
3. Use provider-side idempotency keys and reconcile payment states.

## CWE and OWASP Mapping
- CWE-837: https://cwe.mitre.org/data/definitions/837.html
- CWE-362: https://cwe.mitre.org/data/definitions/362.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-trial-entitlement-abuse`
- `business-logic-mass-assignment-business-fields`
