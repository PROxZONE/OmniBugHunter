---
id: business-logic-workflow-step-bypass
name: "Workflow Step Enforcement"
domain: BusinessLogic
version: 1
severity: high
description: "Reviews multi-step workflows for state validation at every transition."
cwe: [CWE-841, CWE-372]
owasp: [A04:2021]
tags: [workflow, steps, state, sequence]
triggers: ["workflow bypass", "step enforcement", "state machine", "process order"]
safe_testing: "Exercise flows with test accounts, test orders and sandbox payment credentials and bounded request counts."
references:
  - https://cwe.mitre.org/data/definitions/841.html
  - https://cwe.mitre.org/data/definitions/372.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Workflow Step Enforcement

## Overview
Flows that trust step order from the client allow skipping verification, approval or payment steps.

## When to Use
- During secure design, code review or threat modeling for BusinessLogic controls.
- When triaging reports or scanner findings related to: workflow bypass, step enforcement, state machine, process order.

## Detection Checklist
1. Confirm server-side state machine tracks workflow progress and validates each transition.
2. Check endpoints for later steps reject requests for objects not in the required state.
3. Verify approvals and identity checks cannot be skipped by direct endpoint calls.
4. Confirm re-entry and rollback paths enforce the same rules.

## Safe Verification
- Call a later-step endpoint for a test object in an early state and confirm rejection.
- Confirm skipping a required test step blocks final completion.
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
1. Model workflows as explicit server-side state machines with guarded transitions.
2. Attach every action to a resource and validate its state inside transactions.
3. Test out-of-order and duplicate transitions in automated tests.

## CWE and OWASP Mapping
- CWE-841: https://cwe.mitre.org/data/definitions/841.html
- CWE-372: https://cwe.mitre.org/data/definitions/372.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `business-logic-rate-limiting-business-actions`
- `business-logic-account-takeover-flows`
