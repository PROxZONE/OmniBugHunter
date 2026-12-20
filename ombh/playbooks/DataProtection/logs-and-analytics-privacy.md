---
id: data-protection-logs-and-analytics-privacy
name: "Logs and Analytics Privacy"
domain: DataProtection
version: 1
severity: medium
description: "Reviews telemetry, analytics and logs for personal data and sensitive identifiers."
cwe: [CWE-532, CWE-359]
owasp: [A02:2021]
tags: [logs, analytics, privacy, events]
triggers: ["analytics privacy", "event tracking", "log privacy", "personal data in telemetry"]
safe_testing: "Review configuration and sample test data only; mask any personal or secret values before recording evidence."
references:
  - https://cwe.mitre.org/data/definitions/532.html
  - https://cwe.mitre.org/data/definitions/359.html
  - https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
---

# Logs and Analytics Privacy

## Overview
Logs and analytics pipelines often copy request bodies, tokens and personal data into broad-access systems.

## When to Use
- During secure design, code review or threat modeling for DataProtection controls.
- When triaging reports or scanner findings related to: analytics privacy, event tracking, log privacy, personal data in telemetry.

## Detection Checklist
1. Confirm request logging redacts credentials, tokens, cookies and sensitive fields before storage.
2. Check analytics events use minimized identifiers and documented purpose.
3. Verify log and analytics access is role-limited and retention is bounded.
4. Confirm opt-out and consent preferences are honored in tracking code.

## Safe Verification
- Review sample log lines and analytics events from a test run and confirm no secrets or unmasked personal data appear.
- Confirm opt-out in a test session stops non-essential tracking.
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
1. Use allowlist-based logging for request bodies and headers.
2. Centralize redaction in logging middleware and analytics SDK wrappers.
3. Apply retention and access controls to telemetry stores.

## CWE and OWASP Mapping
- CWE-532: https://cwe.mitre.org/data/definitions/532.html
- CWE-359: https://cwe.mitre.org/data/definitions/359.html
- OWASP A02:2021 Cryptographic Failures: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

## Related Skills
- `data-protection-database-backup-protection`
- `data-protection-data-export-protection`
