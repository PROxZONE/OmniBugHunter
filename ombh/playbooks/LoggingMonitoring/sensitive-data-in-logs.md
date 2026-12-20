---
id: logging-monitoring-sensitive-data-in-logs
name: "Sensitive Data in Logs"
domain: LoggingMonitoring
version: 1
severity: medium
description: "Reviews log output for credentials, tokens, cookies and personal data."
cwe: [CWE-532, CWE-200]
owasp: [A09:2021]
tags: [redaction, secrets, logs, privacy]
triggers: ["sensitive data logs", "token redaction", "password in log", "pii redaction"]
safe_testing: "Trigger synthetic test events in a test environment; never alter production logs or audit trails."
references:
  - https://cwe.mitre.org/data/definitions/532.html
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/
---

# Sensitive Data in Logs

## Overview
Logs are widely readable and often retained long-term, so leaked secrets and personal data persist beyond their useful life.

## When to Use
- During secure design, code review or threat modeling for LoggingMonitoring controls.
- When triaging reports or scanner findings related to: sensitive data logs, token redaction, password in log, pii redaction.

## Detection Checklist
1. Confirm headers, cookies, authorization values and request bodies pass through a redaction filter.
2. Check passwords, API keys, tokens and personal identifiers are masked or dropped by default.
3. Verify stack traces and debug logs do not include local variables with secrets.
4. Confirm log retention and access follow the data classification policy.

## Safe Verification
- Search a sample of recent test logs for known test secrets and confirm zero matches.
- Confirm redaction covers nested JSON bodies and query strings.
- Trigger synthetic test events in a test environment; never alter production logs or audit trails.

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
1. Centralize redaction in logging middleware with an allowlist of safe fields.
2. Redact at the source before logs leave the process.
3. Audit logs for exposed secrets and rotate any found.

## CWE and OWASP Mapping
- CWE-532: https://cwe.mitre.org/data/definitions/532.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A09:2021 Security and Monitoring Failures: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/

## Related Skills
- `logging-monitoring-alerting-detection-rules`
- `logging-monitoring-audit-trail-integrity`
