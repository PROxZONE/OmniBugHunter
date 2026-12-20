---
id: ai-security-model-output-validation
name: "Model Output Validation"
domain: AiSecurity
version: 1
severity: medium
description: "Reviews validation and downstream handling of model-generated output."
cwe: [CWE-20, CWE-1427]
owasp: [A04:2021]
tags: [output, validation, llm, schema]
triggers: ["output validation", "structured output", "llm schema", "generated code"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/20.html
  - https://cwe.mitre.org/data/definitions/1427.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Model Output Validation

## Overview
Model output can contain malformed data, unsafe links or code that downstream systems execute.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: output validation, structured output, llm schema, generated code.

## Detection Checklist
1. Confirm structured outputs are validated against schemas before use.
2. Check generated links, identifiers and commands are validated or executed in a sandbox.
3. Verify model output rendered in HTML or Markdown is sanitized.
4. Confirm downstream services never trust model output as authorization or data integrity proof.

## Safe Verification
- Feed a test model response with invalid schema and unsafe link markers through the pipeline and confirm rejection or sanitization.
- Confirm safe structured test output is accepted.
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
1. Validate all model output with strict schemas and safe parsing.
2. Sandbox any execution of generated code or queries.
3. Sanitize rendered Markdown and HTML and restrict outbound links.

## CWE and OWASP Mapping
- CWE-20: https://cwe.mitre.org/data/definitions/20.html
- CWE-1427: https://cwe.mitre.org/data/definitions/1427.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-retrieval-access-control`
- `ai-security-agent-sandboxing`
