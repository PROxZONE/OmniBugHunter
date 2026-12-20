---
id: logging-monitoring-security-event-logging
name: "Security Event Logging"
domain: LoggingMonitoring
version: 1
severity: medium
description: "Reviews coverage of security-relevant events in application logs."
cwe: [CWE-778, CWE-223]
owasp: [A09:2021]
tags: [logging, events, auth, audit]
triggers: ["security logging", "authentication events", "access log", "event coverage"]
safe_testing: "Trigger synthetic test events in a test environment; never alter production logs or audit trails."
references:
  - https://cwe.mitre.org/data/definitions/778.html
  - https://cwe.mitre.org/data/definitions/223.html
  - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/
---

# Security Event Logging

## Overview
Missing logs for authentication, authorization and administrative events prevent detection and investigation.

## When to Use
- During secure design, code review or threat modeling for LoggingMonitoring controls.
- When triaging reports or scanner findings related to: security logging, authentication events, access log, event coverage.

## Detection Checklist
1. Confirm logins, failures, lockouts, privilege changes, secret access and data exports emit structured events.
2. Check events include timestamp, actor, action, target, outcome and source request ID without secrets.
3. Verify log levels and sampling do not drop security events.
4. Confirm logs are shipped to a protected central store.

## Safe Verification
- Trigger representative events with a test account and confirm each appears in the central log with required fields.
- Confirm failed authentication attempts are recorded with reason codes.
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
1. Use one structured logging helper with a security event schema.
2. Ensure security events are never sampled away and are timestamped consistently.
3. Centralize logs with access controls and retention.

## CWE and OWASP Mapping
- CWE-778: https://cwe.mitre.org/data/definitions/778.html
- CWE-223: https://cwe.mitre.org/data/definitions/223.html
- OWASP A09:2021 Security and Monitoring Failures: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/

## Related Skills
- `logging-monitoring-log-injection-prevention`
- `logging-monitoring-sensitive-data-in-logs`
