---
id: ai-security-model-denial-of-service
name: "LLM Resource and Cost Abuse"
domain: AiSecurity
version: 1
severity: medium
description: "Reviews limits on token usage, request volume and model spending."
cwe: [CWE-770, CWE-400]
owasp: [A04:2021]
tags: [cost, tokens, rate-limit, llm]
triggers: ["llm cost abuse", "token limits", "model rate limit", "resource exhaustion ai"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/770.html
  - https://cwe.mitre.org/data/definitions/400.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# LLM Resource and Cost Abuse

## Overview
Unbounded prompts, tool loops or long-running agents can exhaust resources and budgets.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: llm cost abuse, token limits, model rate limit, resource exhaustion ai.

## Detection Checklist
1. Confirm per-user and per-tenant limits exist for requests, input tokens, output tokens and agent steps.
2. Check tool call loops have maximum iteration and time limits.
3. Verify cost and spend budgets trigger alerts and throttling.
4. Confirm large inputs and retrieved context are size-limited before model calls.

## Safe Verification
- Send a bounded test request above configured token limits and confirm rejection or truncation.
- Confirm a test loop hits the maximum step limit and stops.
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
1. Enforce token, step, time and cost quotas in the application layer.
2. Alert on anomalous usage and provide per-tenant budgets.
3. Design agents with deterministic step limits and cancellation.

## CWE and OWASP Mapping
- CWE-770: https://cwe.mitre.org/data/definitions/770.html
- CWE-400: https://cwe.mitre.org/data/definitions/400.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-human-approval-gates`
- `ai-security-prompt-injection-defense`
