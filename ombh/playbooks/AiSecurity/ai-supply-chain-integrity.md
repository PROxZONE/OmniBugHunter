---
id: ai-security-ai-supply-chain-integrity
name: "Model and Dataset Provenance"
domain: AiSecurity
version: 1
severity: medium
description: "Reviews provenance and integrity of models, datasets and AI packages."
cwe: [CWE-1357, CWE-494]
owasp: [A04:2021]
tags: [model, provenance, dataset, supply-chain]
triggers: ["model provenance", "dataset integrity", "model supply chain", "weights verification"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/1357.html
  - https://cwe.mitre.org/data/definitions/494.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Model and Dataset Provenance

## Overview
Unverified model weights, datasets or SDKs can contain tampered artifacts or hidden dependencies.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: model provenance, dataset integrity, model supply chain, weights verification.

## Detection Checklist
1. Confirm models and datasets come from trusted sources with recorded versions and checksums.
2. Check downloaded weights and artifacts are verified against hashes or signatures.
3. Verify AI libraries and SDKs are pinned and scanned like other dependencies.
4. Confirm model updates follow review and evaluation before production rollout.

## Safe Verification
- Verify a test model artifact checksum against the manifest and confirm a modified artifact is rejected.
- Confirm the model registry records version, source and evaluation results.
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
1. Pin and verify model artifacts with checksums or signatures.
2. Keep a model and dataset registry with provenance and approval.
3. Evaluate updates in staging and scan AI dependencies for advisories.

## CWE and OWASP Mapping
- CWE-1357: https://cwe.mitre.org/data/definitions/1357.html
- CWE-494: https://cwe.mitre.org/data/definitions/494.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-ai-logging-redaction`
- `ai-security-model-denial-of-service`
