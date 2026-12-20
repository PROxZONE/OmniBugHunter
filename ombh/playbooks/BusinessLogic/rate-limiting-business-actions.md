---
id: business-logic-rate-limiting-business-actions
name: "Business Action Rate Limits"
domain: BusinessLogic
version: 1
severity: medium
description: "Reviews throttling for business actions beyond authentication endpoints."
cwe: [CWE-770, CWE-799]
owasp: [A04:2021]
tags: [rate-limit, actions, abuse, workflows]
triggers: ["business action limits", "abuse rate limit", "action throttling", "workflow abuse"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/770.html
  - https://cwe.mitre.org/data/definitions/799.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Business Action Rate Limits

## Overview
Actions such as posting, inviting, creating resources or sending messages can be abused for spam or cost inflation.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: business action limits, abuse rate limit, action throttling, workflow abuse.

## Detection Checklist
1. Confirm business actions have per-account and per-resource rate limits.
2. Check limits distinguish trusted and new accounts without relying only on client data.
3. Verify costly actions such as exports, notifications and generation calls have quotas.
4. Confirm limit responses are consistent and do not leak internal state.

## Safe Verification
- Send a bounded sequence of test actions and confirm throttling at the documented threshold.
- Confirm the limit resets after the configured window.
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
1. Apply per-identity and per-resource token buckets in shared storage.
2. Add progressive friction for suspicious patterns and notify owners.
3. Monitor action volumes for anomalies.

## CWE and OWASP Mapping
- CWE-770: https://cwe.mitre.org/data/definitions/770.html
- CWE-799: https://cwe.mitre.org/data/definitions/799.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-account-takeover-flows`
- `business-logic-payment-idempotency`
