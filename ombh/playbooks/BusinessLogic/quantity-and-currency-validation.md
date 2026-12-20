---
id: business-logic-quantity-and-currency-validation
name: "Quantity and Currency Validation"
domain: BusinessLogic
version: 1
severity: high
description: "Reviews quantity, amount and currency fields for bounds and cross-field consistency."
cwe: [CWE-20, CWE-840]
owasp: [A04:2021]
tags: [quantity, currency, bounds, validation]
triggers: ["quantity validation", "negative quantity", "currency mismatch", "numeric bounds"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/20.html
  - https://cwe.mitre.org/data/definitions/840.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Quantity and Currency Validation

## Overview
Negative or extreme quantities and mismatched currencies can create credits, refunds or rounding abuse.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: quantity validation, negative quantity, currency mismatch, numeric bounds.

## Detection Checklist
1. Confirm quantities are integers within documented minimum and maximum bounds on the server.
2. Check totals cannot become negative through credits or refunds without explicit rules.
3. Verify order currency matches the account and payment provider currency.
4. Confirm floating point is not used for money calculations.

## Safe Verification
- Send negative, zero, fractional and huge test quantities and confirm validation rejects invalid values.
- Confirm mismatched test currency is rejected before payment.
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
1. Validate numeric bounds with a schema on the server and reject unknown values.
2. Use integer minor units or decimal types for money.
3. Enforce currency consistency across cart, order and payment.

## CWE and OWASP Mapping
- CWE-20: https://cwe.mitre.org/data/definitions/20.html
- CWE-840: https://cwe.mitre.org/data/definitions/840.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-coupon-voucher-abuse`
- `business-logic-race-condition-protection`
