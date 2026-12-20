---
id: business-logic-account-takeover-flows
name: "Account Recovery and Transfer Abuse"
domain: BusinessLogic
version: 1
severity: high
description: "Reviews account recovery, email or phone change and ownership transfer flows."
cwe: [CWE-620, CWE-640]
owasp: [A04:2021]
tags: [account, transfer, takeover, recovery]
triggers: ["account transfer abuse", "email change abuse", "recovery abuse", "account takeover"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/620.html
  - https://cwe.mitre.org/data/definitions/640.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Account Recovery and Transfer Abuse

## Overview
Account ownership changes and recovery flows can be abused to take over accounts without exploiting code injection.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: account transfer abuse, email change abuse, recovery abuse, account takeover.

## Detection Checklist
1. Confirm email and phone changes require re-authentication and confirmation from both old and new channels.
2. Check recovery and transfer requests notify the original owner with a cancel window.
3. Verify new devices or addresses face a waiting period before sensitive actions.
4. Confirm support-assisted recovery uses identity verification and audit trails.

## Safe Verification
- Walk a test account through email change with a test mailbox and confirm old-address confirmation is required.
- Confirm an in-progress transfer can be cancelled by the owner.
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
1. Require dual confirmation and a delay for ownership changes.
2. Notify the previous owner and block sensitive actions during the cooling period.
3. Log and review support recovery decisions.

## CWE and OWASP Mapping
- CWE-620: https://cwe.mitre.org/data/definitions/620.html
- CWE-640: https://cwe.mitre.org/data/definitions/640.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-payment-idempotency`
- `business-logic-trial-entitlement-abuse`
