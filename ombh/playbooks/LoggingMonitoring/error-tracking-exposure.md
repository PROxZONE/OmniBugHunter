---
id: logging-monitoring-error-tracking-exposure
name: "Error Tracking and Stack Trace Exposure"
domain: LoggingMonitoring
version: 1
severity: medium
description: "Reviews error tracking integrations and user-visible stack traces."
cwe: [CWE-209, CWE-200]
owasp: [A09:2021]
tags: [errors, traces, sentry, exposure]
triggers: ["stack trace exposure", "error tracking", "debug error", "exception leakage"]
safe_testing: "Trigger synthetic test events in a test environment; never alter production logs or audit trails."
references:
  - https://cwe.mitre.org/data/definitions/209.html
  - https://cwe.mitre.org/data/definitions/200.html
  - https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/
---

# Error Tracking and Stack Trace Exposure

## Overview
Error trackers often capture request data and stack traces that leak internals or secrets.

## When to Use
- During secure design, code review or threat modeling for LoggingMonitoring controls.
- When triaging reports or scanner findings related to: stack trace exposure, error tracking, debug error, exception leakage.

## Detection Checklist
1. Confirm production clients receive generic errors with correlation IDs while details stay server-side.
2. Check error tracker data scrubs cookies, headers, tokens and request bodies.
3. Verify source maps are private or access-controlled.
4. Confirm debug error pages are disabled outside development.

## Safe Verification
- Trigger a controlled error on a test endpoint and inspect client response, logs and tracker event for sensitive data.
- Confirm the tracker event is scrubbed.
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
1. Configure error tracking with server-side scrubbing and access controls.
2. Disable verbose error pages in production builds.
3. Review error data for sensitive data on integration changes.

## CWE and OWASP Mapping
- CWE-209: https://cwe.mitre.org/data/definitions/209.html
- CWE-200: https://cwe.mitre.org/data/definitions/200.html
- OWASP A09:2021 Security and Monitoring Failures: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/

## Related Skills
- `logging-monitoring-siem-pipeline-health`
- `logging-monitoring-incident-evidence-retention`
