---
id: data-protection-data-export-protection
name: "Bulk Data Export Protection"
domain: DataProtection
version: 1
severity: high
description: "Reviews bulk export and reporting features for authorization, limits and auditing."
cwe: [CWE-200, CWE-359]
owasp: [A02:2021]
tags: [export, bulk, download, csv]
triggers: ["bulk export", "data export", "csv download", "data harvesting"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/200.html
  - https://cwe.mitre.org/data/definitions/359.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Bulk Data Export Protection

## Overview
Bulk export features can turn a normal account into a full data download path.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: bulk export, data export, csv download, data harvesting.

## Detection Checklist
1. Confirm bulk exports require elevated authorization and are limited to the caller's visible scope.
2. Check exports are rate limited, logged with actor and row counts, and expire.
3. Verify exported files are encrypted or access-controlled and not stored in public buckets.
4. Confirm sensitive fields are minimized or masked in exports unless explicitly required.

## Safe Verification
- Request a test export with a basic test account and confirm scope and field restrictions.
- Confirm export download links expire and are access-controlled.
- Review configuration and sample test data only; mask any personal or secret values before recording evidence.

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
1. Require explicit permissions for bulk export and apply purpose-based field reduction.
2. Log and alert on large exports.
3. Deliver exports through short-lived signed links.

## CWE and OWASP Mapping
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-cache-header-sensitivity`
- `data-protection-api-serialization-exposure`
