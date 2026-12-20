---
id: ai-security-retrieval-access-control
name: "Retrieval and RAG Access Control"
domain: AiSecurity
version: 1
severity: high
description: "Reviews retrieval-augmented generation pipelines for per-user document authorization."
cwe: [CWE-284, CWE-200]
owasp: [A04:2021]
tags: [rag, retrieval, embedding, permissions]
triggers: ["rag access control", "retrieval authorization", "vector search permissions", "document permissions"]
safe_testing: "Use test prompts with harmless markers and isolated test tools; confirm defenses without attempting to extract real secrets or personal data."
references:
  - https://cwe.mitre.org/data/definitions/284.html
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Retrieval and RAG Access Control

## Overview
Vector search that ignores permissions can retrieve and summarize documents the user is not allowed to see.

## When to Use
- During secure design, code review or threat modeling for AiSecurity controls.
- When triaging reports or scanner findings related to: rag access control, retrieval authorization, vector search permissions, document permissions.

## Detection Checklist
1. Confirm retrieval filters by the requesting user's permissions and tenant before similarity search.
2. Check document ingestion records ownership, classification and access groups.
3. Verify cached embeddings and answers are not shared across users with different permissions.
4. Confirm deleted or revoked documents are removed from the index promptly.

## Safe Verification
- Query a test index as a low-privilege test user for a restricted test document and confirm zero results.
- Confirm revoking access removes the document from retrieval for that user.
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
1. Enforce authorization as a mandatory pre-filter and verify it in retrieval code.
2. Keep index metadata synchronized with access changes.
3. Test cross-tenant and cross-role retrieval in automated evals.

## CWE and OWASP Mapping
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `ai-security-agent-sandboxing`
- `ai-security-ai-supply-chain-integrity`
