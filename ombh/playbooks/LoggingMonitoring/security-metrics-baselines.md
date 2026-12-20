---
id: logging-monitoring-security-metrics-baselines
name: "Security Metrics and Baselines"
domain: LoggingMonitoring
version: 1
severity: low
description: "Reviews security metrics used to track control health over time."
cwe: [CWE-1059]
owasp: [A09:2021]
tags: [metrics, baseline, slo, kpi]
triggers: ["security metrics", "baseline", "kpi", "trend monitoring"]
safe_testing: "Trigger synthetic test events in a test environment; never alter production logs or audit trails."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/
---

# Security Metrics and Baselines

## Overview
Metrics without baselines and owners do not drive action and can hide regressions.

## When to Use
- During secure design, code review or threat modeling for LoggingMonitoring controls.
- When triaging reports or scanner findings related to: security metrics, baseline, kpi, trend monitoring.

## Detection Checklist
1. Confirm metrics cover authentication failures, patch latency, secret exposure and access review completion.
2. Check each metric has an owner, target and review cadence.
3. Verify metrics are derived from reliable data sources and not manually edited.
4. Confirm regressions trigger follow-up work.

## Safe Verification
- Recompute a sample metric from raw test data and confirm it matches the dashboard value.
- Confirm the dashboard shows a baseline and target for each metric.
- Trigger synthetic test events in a test environment; never alter production logs or audit trails.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: low.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Automate metric collection from logs and scanners.
2. Set targets and review trends monthly.
3. Tie metric regressions to tracked remediation work.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A09:2021 Security and Monitoring Failures: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/

## Related Skills
- `logging-monitoring-security-event-logging`
- `logging-monitoring-log-injection-prevention`
