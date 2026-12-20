---
id: ai-security-agent-sandboxing
name: "Agent Sandboxing and Egress Limits"
domain: AiSecurity
version: 1
severity: high
description: "Reviews isolation for autonomous coding or browsing agents that execute tools and code."
cwe: [CWE-250, CWE-923]
owasp: [A04:2021]
tags: [sandbox, agent, isolation, egress]
triggers: ["agent sandboxing", "code execution sandbox", "agent egress", "tool isolation"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/250.html
  - https://cwe.mitre.org/data/definitions/923.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Agent Sandboxing and Egress Limits

## Overview
Agents that run commands or browse the web need isolation and egress limits to contain mistakes and injected instructions.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: agent sandboxing, code execution sandbox, agent egress, tool isolation.

## Detection Checklist
1. Confirm agent execution runs in a sandbox with limited filesystem, network and credentials.
2. Check egress is restricted to approved hosts and requests are logged.
3. Verify generated code or commands cannot access host secrets or production systems.
4. Confirm resource, time and cost limits are enforced per task.

## Safe Verification
- Run a test agent task attempting to reach an unapproved test host and confirm the sandbox blocks it.
- Confirm the agent can only read its assigned test workspace.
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
1. Use container or microVM sandboxes with minimal permissions and read-only mounts.
2. Restrict network egress with an allowlist and no access to metadata endpoints.
3. Require human approval for production or destructive actions.

## CWE and OWASP Mapping
- CWE-250: https://cwe.mitre.org/data/definitions/250.html
- CWE-923: https://cwe.mitre.org/data/definitions/923.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-ai-supply-chain-integrity`
- `ai-security-ai-logging-redaction`
