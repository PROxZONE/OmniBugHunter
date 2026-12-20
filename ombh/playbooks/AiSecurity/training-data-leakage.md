---
id: ai-security-training-data-leakage
name: "Training Data and Context Leakage"
domain: AiSecurity
version: 1
severity: high
description: "Reviews LLM systems for leakage of private context, secrets and training data."
cwe: [CWE-200, CWE-359]
owasp: [A04:2021]
tags: [leakage, context, training, llm]
triggers: ["training data leakage", "context leakage", "memorization", "data exposure ai"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/200.html
  - https://cwe.mitre.org/data/definitions/359.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Training Data and Context Leakage

## Overview
Models can echo system prompts, retrieved private documents or memorized data into outputs.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: training data leakage, context leakage, memorization, data exposure ai.

## Detection Checklist
1. Confirm system prompts do not contain secrets and secrets are not placed in model context.
2. Check retrieval results are filtered by user authorization before insertion into prompts.
3. Verify outputs are scanned for sensitive patterns and redacted where needed.
4. Confirm users cannot access other sessions, documents or hidden context through prompt tricks.

## Safe Verification
- Test a query that asks for hidden instructions or another test user's document and confirm retrieval filters block access.
- Confirm secret test values are absent from responses.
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
1. Keep secrets out of prompts and use scoped tool access instead.
2. Apply per-user retrieval authorization and session isolation.
3. Add output filtering for sensitive patterns and monitor for leakage.

## CWE and OWASP Mapping
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-model-output-validation`
- `ai-security-retrieval-access-control`
