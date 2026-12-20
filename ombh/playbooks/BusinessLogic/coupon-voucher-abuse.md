---
id: business-logic-coupon-voucher-abuse
name: "Coupon and Voucher Abuse Prevention"
domain: BusinessLogic
version: 1
severity: medium
description: "Reviews coupon and promotion rules for reuse, stacking and account limits."
cwe: [CWE-840, CWE-799]
owasp: [A04:2021]
tags: [coupon, voucher, discount, abuse]
triggers: ["coupon abuse", "voucher reuse", "discount stacking", "promotion limit"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/840.html
  - https://cwe.mitre.org/data/definitions/799.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Coupon and Voucher Abuse Prevention

## Overview
Promotions can be combined, reused or applied across accounts to obtain unintended discounts.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: coupon abuse, voucher reuse, discount stacking, promotion limit.

## Detection Checklist
1. Confirm coupon redemption is idempotent and limited per account, order and campaign.
2. Check stacking rules and minimum spend are enforced server-side.
3. Verify coupon codes are not guessable in bulk and trial endpoints are rate limited.
4. Confirm redemptions are recorded atomically to prevent race-based reuse.

## Safe Verification
- Redeem a test coupon twice and confirm the second attempt is rejected.
- Confirm two test coupons that should not stack are refused together.
- Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts.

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
1. Enforce redemption rules in a transaction with unique constraints.
2. Rate limit coupon validation endpoints and use enough code entropy.
3. Log promotions applied to each order for audit.

## CWE and OWASP Mapping
- CWE-840: https://cwe.mitre.org/data/definitions/840.html
- CWE-799: https://cwe.mitre.org/data/definitions/799.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-race-condition-protection`
- `business-logic-workflow-step-bypass`
