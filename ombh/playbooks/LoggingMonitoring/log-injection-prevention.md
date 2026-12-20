---
id: logging-monitoring-log-injection-prevention
name: "Log Injection Prevention"
domain: LoggingMonitoring
version: 1
severity: medium
description: "Reviews log encoding for user-controlled values."
cwe: [CWE-117, CWE-93]
owasp: [A09:2021]
tags: [log-injection, newline, escaping, logs]
triggers: ["log injection", "newline in logs", "log forging", "log encoding"]
safe_testing: "Trigger synthetic test events in a test environment; never alter production logs or audit trails."
references:
  - https://cwe.mitre.org/data/definitions/117.html
  - https://cwe.mitre.org/data/definitions/93.html
  - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/
---

# Log Injection Prevention

## Overview
Unescaped newlines and control characters let user input forge log entries or confuse parsers.

## When to Use
- During secure design, code review or threat modeling for LoggingMonitoring controls.
- When triaging reports or scanner findings related to: log injection, newline in logs, log forging, log encoding.

## Detection Checklist
1. Confirm user-controlled values are encoded or JSON-serialized before logging.
2. Check newlines, carriage returns and terminal control characters are escaped.
3. Verify log parsers and SIEM rules are not confused by structured fields.
4. Confirm log messages cannot inject fake timestamps or severity levels.

## Safe Verification
- Submit a test input containing newline and tab markers and confirm it appears escaped in a single log entry.
- Confirm the log parser reports one event.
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
1. Use structured JSON logging and never interpolate raw strings into formatted messages.
2. Encode control characters in one logging helper.
3. Validate log pipeline parsing against hostile test inputs.

## CWE and OWASP Mapping
- CWE-117: https://cwe.mitre.org/data/definitions/117.html
- CWE-93: https://cwe.mitre.org/data/definitions/93.html
- OWASP A09:2021 Security and Monitoring Failures: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/

## Related Skills
- `logging-monitoring-sensitive-data-in-logs`
- `logging-monitoring-alerting-detection-rules`
