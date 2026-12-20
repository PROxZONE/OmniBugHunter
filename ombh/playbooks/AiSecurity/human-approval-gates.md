---
id: ai-security-human-approval-gates
name: "Human Approval for High-Risk Actions"
domain: AiSecurity
version: 1
severity: medium
description: "Reviews approval gates before AI agents or automations take high-impact actions."
cwe: [CWE-863, CWE-1427]
owasp: [A04:2021]
tags: [approval, human, agent, workflow]
triggers: ["human approval", "agent approval gate", "high risk action", "confirmation step"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/863.html
  - https://cwe.mitre.org/data/definitions/1427.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Human Approval for High-Risk Actions

## Overview
Human approval with clear context limits the impact of model errors and injected instructions.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: human approval, agent approval gate, high risk action, confirmation step.

## Detection Checklist
1. Confirm high-impact actions such as payments, deletions, code merges and external messages require explicit human approval.
2. Check approval prompts show the exact action, target and arguments in a readable summary.
3. Verify approvals are bound to the specific request and expire if context changes.
4. Confirm audit logs record approver identity and decision.

## Safe Verification
- Run a test workflow requesting a high-impact action and confirm it pauses for approval and executes only after approval.
- Confirm a modified request requires new approval.
- Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data.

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
1. Classify actions by impact and route high-impact ones through approval gates.
2. Bind approval to a signed request hash and show full context.
3. Log approvals and provide a cancel path before execution.

## CWE and OWASP Mapping
- CWE-863: https://cwe.mitre.org/data/definitions/863.html
- CWE-1427: https://cwe.mitre.org/data/definitions/1427.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-prompt-injection-defense`
- `ai-security-llm-tool-call-authorization`
