---
id: ai-security-llm-tool-call-authorization
name: "LLM Tool Call Authorization"
domain: AiSecurity
version: 1
severity: high
description: "Reviews permissions and validation for tools invoked by LLM agents."
cwe: [CWE-862, CWE-285]
owasp: [A04:2021]
tags: [tool, llm, agent, authorization]
triggers: ["llm tool authorization", "agent permissions", "function calling", "tool allowlist"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/862.html
  - https://cwe.mitre.org/data/definitions/285.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# LLM Tool Call Authorization

## Overview
Model-driven tool calls need the same authorization and input validation as direct API calls.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: llm tool authorization, agent permissions, function calling, tool allowlist.

## Detection Checklist
1. Confirm each tool checks caller identity and per-action permissions server-side before execution.
2. Check tool arguments are schema-validated and resource scopes are bound to the user, not chosen by the model.
3. Verify destructive or expensive tools require confirmation or approval.
4. Confirm tool allowlists are per workflow and least privilege.

## Safe Verification
- Call a test workflow where the model requests an out-of-scope tool action and confirm policy denial.
- Confirm an argument outside the schema is rejected before execution.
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
1. Put a policy layer between the model and tools that validates identity, scope and arguments.
2. Expose narrow task-specific tools instead of generic shell or database tools.
3. Log every tool call with arguments and decision for review.

## CWE and OWASP Mapping
- CWE-862: https://cwe.mitre.org/data/definitions/862.html
- CWE-285: https://cwe.mitre.org/data/definitions/285.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-training-data-leakage`
- `ai-security-model-output-validation`
