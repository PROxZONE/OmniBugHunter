---
id: logging-monitoring-incident-evidence-retention
name: "Incident Evidence Retention"
domain: LoggingMonitoring
version: 1
severity: low
description: "Reviews retention and preservation of logs and artifacts for incident response."
cwe: [CWE-778, CWE-212]
owasp: [A09:2021]
tags: [evidence, retention, incident, forensics]
triggers: ["evidence retention", "log retention", "forensic readiness", "incident logs"]
safe_testing: "Trigger synthetic test events in a test environment; never alter production logs or audit trails."
references:
  - https://cwe.mitre.org/data/definitions/778.html
  - https://cwe.mitre.org/data/definitions/212.html
  - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/
---

# Incident Evidence Retention

## Overview
Short retention or uncontrolled cleanup destroys the evidence needed to scope an incident.

## When to Use
- During secure design, code review or threat modeling for LoggingMonitoring controls.
- When triaging reports or scanner findings related to: evidence retention, log retention, forensic readiness, incident logs.

## Detection Checklist
1. Confirm retention periods cover investigation timelines and legal requirements.
2. Check a legal hold or preservation procedure can freeze relevant logs and artifacts.
3. Verify evidence storage is access-controlled and hash-recorded.
4. Confirm privacy rules allow preserving security evidence.

## Safe Verification
- Confirm a test incident snapshot can be exported with hashes and access log.
- Confirm retention policy matches documented requirements.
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
1. Define retention tiers for security, audit and debug logs.
2. Document a preservation procedure with chain-of-custody fields.
3. Test evidence export quarterly.

## CWE and OWASP Mapping
- CWE-778: https://cwe.mitre.org/data/definitions/778.html
- CWE-212: https://cwe.mitre.org/data/definitions/212.html
- OWASP A09:2021 Security and Monitoring Failures: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/

## Related Skills
- `logging-monitoring-security-metrics-baselines`
- `logging-monitoring-security-event-logging`
