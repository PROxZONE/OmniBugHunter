---
id: business-logic-price-tampering-controls
name: "Price and Amount Integrity"
domain: BusinessLogic
version: 1
severity: high
description: "Reviews pricing and amount calculation for server-side authority and tamper resistance."
cwe: [CWE-840, CWE-472]
owasp: [A04:2021]
tags: [price, amount, checkout, tamper]
triggers: ["price tampering", "amount integrity", "checkout price", "server-side pricing"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/840.html
  - https://cwe.mitre.org/data/definitions/472.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Price and Amount Integrity

## Overview
Trusting client-supplied prices or totals lets users buy items or services at arbitrary amounts.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: price tampering, amount integrity, checkout price, server-side pricing.

## Detection Checklist
1. Confirm prices, discounts and totals are computed and validated server-side from trusted catalog data.
2. Check client-submitted amounts are ignored or compared against server values and rejected on mismatch.
3. Verify payment provider amounts match the server order record.
4. Confirm currency, tax and rounding are handled server-side with integer minor units.

## Safe Verification
- Change a test cart price in a local test client and confirm the server rejects or recomputes the total.
- Confirm the payment intent amount equals the stored order total.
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
1. Calculate all amounts on the server from immutable catalog records.
2. Recompute and compare totals before payment creation.
3. Record price snapshots with orders for auditing.

## CWE and OWASP Mapping
- CWE-840: https://cwe.mitre.org/data/definitions/840.html
- CWE-472: https://cwe.mitre.org/data/definitions/472.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-quantity-and-currency-validation`
- `business-logic-coupon-voucher-abuse`
