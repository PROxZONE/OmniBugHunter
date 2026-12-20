---
id: data-protection-api-serialization-exposure
name: "Over-Posting and Serialization Exposure"
domain: DataProtection
version: 1
severity: medium
description: "Reviews request deserialization and response serialization for unintended field access."
cwe: [CWE-213, CWE-915]
owasp: [A02:2021]
tags: [over-posting, serialization, dto, assignment]
triggers: ["over-posting", "serialization exposure", "dto binding", "extra fields"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/213.html
  - https://cwe.mitre.org/data/definitions/915.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Over-Posting and Serialization Exposure

## Overview
Serializing internal objects or binding raw input to models exposes or modifies fields outside the contract.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: over-posting, serialization exposure, dto binding, extra fields.

## Detection Checklist
1. Confirm request models use explicit allowlisted fields and reject unknown keys.
2. Check internal-only fields cannot be read through query expansion or include parameters.
3. Verify polymorphic deserialization restricts allowed types.
4. Confirm nested object binding respects field-level authorization.

## Safe Verification
- Send a test request with an unexpected field and confirm rejection or ignoring without state change.
- Confirm include or expand parameters cannot return unauthorized relations.
- Review configuration and sample test data only; mask any personal or secret values before recording evidence.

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
1. Use separate request and response models and map fields explicitly.
2. Deny unknown fields on sensitive operations.
3. Test serialization contracts for exposed internal fields.

## CWE and OWASP Mapping
- CWE-213: https://cwe.mitre.org/data/definitions/213.html
- CWE-915: https://cwe.mitre.org/data/definitions/915.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-sensitive-data-classification`
- `data-protection-pii-minimization`
