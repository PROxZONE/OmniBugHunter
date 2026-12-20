---
id: business-logic-race-condition-protection
name: "Race Condition Protection"
domain: BusinessLogic
version: 1
severity: high
description: "Reviews state-changing operations for atomicity and concurrency control."
cwe: [CWE-362, CWE-367]
owasp: [A04:2021]
tags: [race, concurrency, transaction, locking]
triggers: ["race condition", "concurrent request", "atomic update", "time-of-check"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/362.html
  - https://cwe.mitre.org/data/definitions/367.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Race Condition Protection

## Overview
Parallel requests can pass checks simultaneously and duplicate actions such as withdrawals, redemptions or bookings.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: race condition, concurrent request, atomic update, time-of-check.

## Detection Checklist
1. Confirm critical updates use atomic operations, row locks or optimistic version checks.
2. Check idempotency keys or unique constraints prevent duplicate processing.
3. Verify multi-step flows revalidate state inside the same transaction.
4. Confirm external side effects happen after durable state transitions.

## Safe Verification
- Send two concurrent identical test requests for a limited test resource and confirm only one succeeds.
- Confirm the final state reflects a single operation.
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
1. Use transactions with appropriate isolation and conditional updates.
2. Add unique constraints and idempotency keys for critical operations.
3. Test concurrency paths with automated load tests.

## CWE and OWASP Mapping
- CWE-362: https://cwe.mitre.org/data/definitions/362.html
- CWE-367: https://cwe.mitre.org/data/definitions/367.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-workflow-step-bypass`
- `business-logic-rate-limiting-business-actions`
