---
id: data-protection-response-data-redaction
name: "Response Data Redaction"
domain: DataProtection
version: 1
severity: medium
description: "Reviews API response shaping for sensitive field exposure."
cwe: [CWE-200, CWE-213]
owasp: [A02:2021]
tags: [redaction, response, serialization, api]
triggers: ["response redaction", "sensitive field exposure", "serializer", "api response"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/200.html
  - https://cwe.mitre.org/data/definitions/213.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Response Data Redaction

## Overview
Returning full database objects leaks password hashes, internal flags and other users' data.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: response redaction, sensitive field exposure, serializer, api response.

## Detection Checklist
1. Confirm responses use explicit output schemas or serializers rather than raw model dumps.
2. Check hidden fields such as hashes, tokens, internal notes and billing details are excluded by default.
3. Verify nested relations respect visibility and authorization.
4. Confirm error objects do not embed raw input or internal state.

## Safe Verification
- Request representative test endpoints and inspect response keys for unexpected sensitive fields.
- Confirm serializers exclude restricted fields by default.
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
1. Use response DTOs with allowlisted fields and deny-by-default serialization.
2. Keep internal fields separate from public models.
3. Add schema assertions in API tests for sensitive key absence.

## CWE and OWASP Mapping
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- CWE-213: https://cwe.mitre.org/data/definitions/213.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-logs-and-analytics-privacy`
- `data-protection-database-backup-protection`
