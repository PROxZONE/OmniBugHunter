---
id: logging-monitoring-audit-trail-integrity
name: "Audit Trail Integrity"
domain: LoggingMonitoring
version: 1
severity: high
description: "Reviews audit logs for tamper resistance and completeness."
cwe: [CWE-117, CWE-353]
owasp: [A09:2021]
tags: [audit, integrity, tamper, append-only]
triggers: ["audit trail integrity", "tamper-evident log", "append-only audit", "log integrity"]
safe_testing: "Trigger synthetic test events in a test environment; never alter production logs or audit trails."
references:
  - https://cwe.mitre.org/data/definitions/117.html
  - https://cwe.mitre.org/data/definitions/353.html
  - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/
---

# Audit Trail Integrity

## Overview
Audit records must be append-only and verify that critical actions occurred in order.

## When to Use
- During secure design, code review or threat modeling for LoggingMonitoring controls.
- When triaging reports or scanner findings related to: audit trail integrity, tamper-evident log, append-only audit, log integrity.

## Detection Checklist
1. Confirm audit records are written to append-only or write-once storage with restricted access.
2. Check entries include sequence or hash chaining or signed batches.
3. Verify application identities cannot modify or delete audit entries.
4. Confirm time sources are synchronized and retention meets policy.

## Safe Verification
- Verify a test audit entry cannot be edited or deleted by application credentials.
- Confirm missing sequence gaps trigger an alert.
- Trigger synthetic test events in a test environment; never alter production logs or audit trails.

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
1. Use append-only storage with separate write and read permissions.
2. Add hash chaining or periodic signed digests.
3. Monitor for gaps and unexpected retention changes.

## CWE and OWASP Mapping
- CWE-117: https://cwe.mitre.org/data/definitions/117.html
- CWE-353: https://cwe.mitre.org/data/definitions/353.html
- OWASP A09:2021 Security and Monitoring Failures: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/

## Related Skills
- `logging-monitoring-anomaly-monitoring`
- `logging-monitoring-error-tracking-exposure`
