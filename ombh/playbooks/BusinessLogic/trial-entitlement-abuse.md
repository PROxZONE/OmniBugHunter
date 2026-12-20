---
id: business-logic-trial-entitlement-abuse
name: "Trial and Entitlement Abuse"
domain: BusinessLogic
version: 1
severity: medium
description: "Reviews trial, plan and entitlement enforcement on the server."
cwe: [CWE-840, CWE-284]
owasp: [A04:2021]
tags: [trial, entitlement, subscription, limits]
triggers: ["trial abuse", "entitlement check", "subscription bypass", "feature gating"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/840.html
  - https://cwe.mitre.org/data/definitions/284.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Trial and Entitlement Abuse

## Overview
Trials and paid features can be accessed repeatedly or without active entitlement when checks live only in the client.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: trial abuse, entitlement check, subscription bypass, feature gating.

## Detection Checklist
1. Confirm entitlements are checked server-side for every gated action and API.
2. Check trials are bound to verified identities and abuse signals with limits.
3. Verify expired, cancelled and refunded subscriptions lose access promptly.
4. Confirm feature limits are enforced by the backend and not only the UI.

## Safe Verification
- Use a test account with an expired plan and confirm gated API calls are denied.
- Confirm a cancelled test subscription loses access after the grace period.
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
1. Centralize entitlement checks in the backend authorization layer.
2. Bind trials to verified identity attributes and review abuse signals.
3. Process subscription lifecycle events idempotently and promptly.

## CWE and OWASP Mapping
- CWE-840: https://cwe.mitre.org/data/definitions/840.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-mass-assignment-business-fields`
- `business-logic-price-tampering-controls`
