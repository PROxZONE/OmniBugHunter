---
id: logging-monitoring-siem-pipeline-health
name: "SIEM Pipeline Health"
domain: LoggingMonitoring
version: 1
severity: low
description: "Reviews monitoring of log ingestion and pipeline health."
cwe: [CWE-778, CWE-1059]
owasp: [A09:2021]
tags: [siem, pipeline, health, ingestion]
triggers: ["siem health", "log pipeline", "ingestion monitoring", "log gap"]
safe_testing: "Trigger synthetic test events in a test environment; never alter production logs or audit trails."
references:
  - https://cwe.mitre.org/data/definitions/778.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/
---

# SIEM Pipeline Health

## Overview
Silent log ingestion failures create blind spots without any application error.

## When to Use
- During secure design, code review or threat modeling for LoggingMonitoring controls.
- When triaging reports or scanner findings related to: siem health, log pipeline, ingestion monitoring, log gap.

## Detection Checklist
1. Confirm ingestion lag, dropped events, parser failures and storage errors are monitored.
2. Check alerts exist for silence from critical sources and volume drops.
3. Verify pipeline configuration changes are reviewed and versioned.
4. Confirm backups or buffering protect against short outages.

## Safe Verification
- Confirm a test event reaches the SIEM within the target latency and view current pipeline health metrics.
- Confirm a paused test source triggers a silence alert.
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
1. Monitor per-source event rates and missing-heartbeat alerts.
2. Buffer logs locally during outages and version pipeline configs.
3. Test detection paths end-to-end after pipeline changes.

## CWE and OWASP Mapping
- CWE-778: https://cwe.mitre.org/data/definitions/778.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A09:2021 Security and Monitoring Failures: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/

## Related Skills
- `logging-monitoring-incident-evidence-retention`
- `logging-monitoring-security-metrics-baselines`
