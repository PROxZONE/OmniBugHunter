---
name: business-logic
version: 2
task: playbook
description: "Business-logic testing: price and quantity tampering, currency manipulation, coupon abuse, parameter pollution and race conditions."
cwe: [CWE-472, CWE-840, CWE-1284, CWE-235, CWE-362, CWE-367, CWE-682]
owasp: [A04:2021, A03:2021]
tags: [business-logic, price-tampering, quantity-tampering, coupons, currency, race-condition, hpp, checkout]
bug_classes: [business_logic.*, injection.http_parameter_pollution]
safe_testing: "Use small order amounts and test accounts; never complete payment, never exhaust stock, and limit concurrent requests to 3-5 on the test user's own resources."
remediation_focus: "Recompute prices, discounts and totals on the server from trusted data, validate quantity and currency ranges, and serialize state changes with atomic transactions and idempotency keys."
---

## Overview
Business-logic flaws are valid states an application accepts that it never intended: paying less, receiving more, or repeating an action that should happen once. A finding requires the final server-side state (order total, credit, stock, entitlement) to change — not merely a reflected field.

## Checklist
1. Map the purchase / checkout / wallet flow through the recipe (`business.flows`). Run `run_check` with `business_logic`.
2. Price tampering: send price = 0, negative, 0.01, very large negative. A finding needs the final order/total to be accepted at the reduced amount, not just a 200 echo.
3. Quantity tampering: quantity = 0, -1, -100, 1e9, fractional 0.5. Negative or zero quantity that reduces total or creates credit is high; unbounded quantity accepted is high (stock/limit bypass / overflow).
4. Currency manipulation: change currency code without conversion.
5. Discount/coupon abuse: client-controlled discount amount, stacking the same coupon, negative discount.
6. Parameter pollution: duplicate JSON keys or duplicate form fields (first parsed by validator, last by checkout).
7. Race conditions: gift cards, coupons, withdrawals, redemptions — concurrent requests exceeding the allowed number of successes.
8. Integer/rounding: weird decimals, large values, rounding to zero.
9. Never report a finding if the server recomputes the price correctly (e.g. a safe quote endpoint).

## CWE / OWASP Mapping
| Weakness | CWE | OWASP Top 10:2021 |
|---|---|---|
| Client-controlled price / amount | CWE-472, CWE-840 | A04 Insecure Design |
| Unbounded or negative quantity | CWE-840, CWE-1284 | A04 Insecure Design |
| Coupon stacking / discount abuse | CWE-840 | A04 Insecure Design |
| HTTP parameter pollution | CWE-235 | A03 Injection |
| Race condition / concurrent redemption | CWE-362, CWE-367 | A04 Insecure Design |
| Rounding and numeric overflow | CWE-682, CWE-190 | A04 Insecure Design |

## Safe Verification Criteria
- Confirm the defect in the server's final state (order confirmation, balance, stock, entitlement), not a single response body.
- Keep test values small and use the configured test identity's own cart/account.
- Race tests send at most 3-5 concurrent requests and stop at the first excess success.
- Never complete real payments, withdrawals or transfers; use sandbox or test flows only.

## Evidence Redaction Checklist
- Redact `Authorization`, `Cookie`, `Set-Cookie`, payment card numbers, CVV, bank details and session ids.
- Mask customer names, emails and addresses; keep only order ids, numeric amounts and the server response fragment proving the state change.
- Record the exact request sequence (baseline, tampered request, confirmation read) with timestamps.

## Severity Rubric
| Severity | Criteria |
|---|---|
| Critical | Direct financial loss at scale: negative quantity or price producing arbitrary credit or free goods, unlimited coupon redemption. |
| High | Price or quantity tampering accepted by the final order; unbounded quantity; coupon stacking that reduces total repeatedly. |
| Medium | Currency manipulation without conversion that changes the charged amount, rounding abuse with small but repeatable gain. |
| Low | Client-supplied amounts or discounts reflected but not used in the final total. |
| Info | Logic observation with no state change. |

## Remediation Guidance
- Recompute price, tax, discount and total on the server from the product catalog and trusted rules; ignore client-supplied amounts.
- Validate quantity as an integer within per-order and per-user limits; reject zero, negative, fractional and oversized values.
- Derive currency and exchange rates server-side; store amounts as integer minor units.
- Bind coupons to the account and cart with single-use atomic redemption (`UPDATE ... WHERE used = 0`); reject duplicate/conflicting parameters.
- Serialize state transitions in a transaction or with optimistic locking and idempotency keys.
