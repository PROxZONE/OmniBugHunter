---
id: logging-monitoring-alerting-detection-rules
name: "Alerting and Detection Rules"
domain: LoggingMonitoring
version: 1
severity: medium
description: "Reviews alert rules for key abuse and failure scenarios with actionable thresholds."
cwe: [CWE-778, CWE-1059]
owasp: [A09:2021]
tags: [alerting, detection, rules, monitoring]
triggers: ["detection rules", "alerting thresholds", "suspicious activity", "monitoring rules"]
safe_testing: "Trigger synthetic test events in a test environment; never alter production logs or audit trails."
references:
  - https://cwe.mitre.org/data/definitions/778.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/
---

# Alerting and Detection Rules

## Overview
Even good logs are useless when no rules turn suspicious patterns into alerts with owners.

## When to Use
- During secure design, code review or threat modeling for LoggingMonitoring controls.
- When triaging reports or scanner findings related to: detection rules, alerting thresholds, suspicious activity, monitoring rules.

## Detection Checklist
1. Confirm rules exist for repeated auth failures, privilege changes, mass data access, secret misuse and error spikes.
2. Check thresholds account for legitimate bursts and include runbook links and owners.
3. Verify alerts fire in test drills and route to the on-call channel.
4. Confirm low-signal alerts are tuned to avoid fatigue.

## Safe Verification
- Trigger a synthetic test event above the configured threshold in a test environment and confirm an alert is delivered.
- Confirm the alert includes actor, count, service and runbook reference.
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
1. Define detection rules as code and test them in CI.
2. Pair every alert with an owner, severity and first-response steps.
3. Review alert volume and false positives on a schedule.

## CWE and OWASP Mapping
- CWE-778: https://cwe.mitre.org/data/definitions/778.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A09:2021 Security and Monitoring Failures: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/

## Related Skills
- `logging-monitoring-audit-trail-integrity`
- `logging-monitoring-anomaly-monitoring`
