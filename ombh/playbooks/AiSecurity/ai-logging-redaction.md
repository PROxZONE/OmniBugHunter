---
id: ai-security-ai-logging-redaction
name: "AI Conversation Logging Redaction"
domain: AiSecurity
version: 1
severity: medium
description: "Reviews logging and retention of prompts, responses and tool calls."
cwe: [CWE-532, CWE-359]
owasp: [A04:2021]
tags: [logging, conversations, redaction, llm]
triggers: ["ai logging redaction", "prompt logs", "conversation retention", "pii in prompts"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/532.html
  - https://cwe.mitre.org/data/definitions/359.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# AI Conversation Logging Redaction

## Overview
Prompts and responses frequently contain personal data, secrets and internal context that should not be broadly retained.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: ai logging redaction, prompt logs, conversation retention, pii in prompts.

## Detection Checklist
1. Confirm prompt and response logs pass through redaction for secrets and personal data.
2. Check retention periods and access controls limit who can read conversation logs.
3. Verify logs include safety events and tool decisions with identifiers rather than full sensitive content.
4. Confirm user deletion requests remove conversation logs where required.

## Safe Verification
- Inspect sample test conversation logs and confirm test secrets and personal identifiers are redacted.
- Confirm retention deletion removes old test conversations.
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
1. Use allowlist-based logging with redaction and short retention for raw content.
2. Keep safety and audit metadata separately with proper access.
3. Document retention and honor deletion requests across stores.

## CWE and OWASP Mapping
- CWE-532: https://cwe.mitre.org/data/definitions/532.html
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-model-denial-of-service`
- `ai-security-human-approval-gates`
