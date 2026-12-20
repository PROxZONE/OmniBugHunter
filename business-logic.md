---
name: business-logic
version: 1
task: playbook
---
## Business-logic testing checklist
1. Map the purchase / checkout / wallet flow through the recipe (`business.flows`). Run `run_check` with `business_logic`.
2. Price tampering: send price = 0, negative, 0.01, very large negative. A finding needs the final order/total to be accepted at the reduced amount, not just a 200 echo.
3. Quantity tampering: quantity = 0, -1, -100, 1e9, fractional 0.5. Negative or zero quantity that reduces total or creates credit is high; unbounded quantity accepted is high (stock/limit bypass / overflow).
4. Currency manipulation: change currency code without conversion.
5. Discount/coupon abuse: client-controlled discount amount, stacking the same coupon, negative discount.
6. Parameter pollution: duplicate JSON keys or duplicate form fields (first parsed by validator, last by checkout).
7. Race conditions: gift cards, coupons, withdrawals, redemptions — concurrent requests exceeding the allowed number of successes.
8. Integer/rounding: weird decimals, large values, rounding to zero.
9. Never report a finding if the server recomputes the price correctly (e.g. a safe quote endpoint).
