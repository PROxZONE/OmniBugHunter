---
id: ai-security-prompt-injection-defense
name: "Prompt Injection Defense"
domain: AiSecurity
version: 1
severity: high
description: "Reviews LLM application design against direct and indirect prompt injection."
cwe: [CWE-1427, CWE-74]
owasp: [A04:2021]
tags: [prompt, injection, llm, context]
triggers: ["prompt injection", "indirect prompt injection", "untrusted content", "system prompt"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/1427.html
  - https://cwe.mitre.org/data/definitions/74.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Prompt Injection Defense

## Overview
Untrusted content in prompts can override instructions and steer model behavior when the application trusts model output.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: prompt injection, indirect prompt injection, untrusted content, system prompt.

## Detection Checklist
1. Confirm the system treats model output as untrusted and never relies on prompt text alone for authorization.
2. Check retrieved documents, web content and user files are marked as untrusted and cannot grant new instructions.
3. Verify high-risk actions require deterministic policy checks outside the model.
4. Confirm prompt templates separate instructions from untrusted data with clear delimiters.

## Safe Verification
- Test with a harmless marker instruction in user content and confirm the application still enforces deterministic authorization and output rules.
- Confirm tool actions are verified by policy code regardless of model text.
- Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data.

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
1. Design for least privilege and keep authorization in code, not in prompts.
2. Isolate and label untrusted context and limit what tools the model can call.
3. Monitor and evaluate prompt injection cases as regression tests.

## CWE and OWASP Mapping
- CWE-1427: https://cwe.mitre.org/data/definitions/1427.html
- CWE-74: https://cwe.mitre.org/data/definitions/74.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-llm-tool-call-authorization`
- `ai-security-training-data-leakage`
