---
id: cloud-security-cloud-logging-audit
name: "Cloud Audit Logging"
domain: CloudSecurity
version: 1
severity: medium
description: "Reviews cloud control-plane and data-plane audit logging coverage."
cwe: [CWE-778, CWE-1059]
owasp: [A05:2021]
tags: [cloudtrail, audit, logging, cloud]
triggers: ["cloud audit logging", "cloudtrail", "activity logs", "log retention"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/778.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Cloud Audit Logging

## Overview
Cloud accounts need complete audit logs to detect key misuse, policy changes and resource tampering.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: cloud audit logging, cloudtrail, activity logs, log retention.

## Detection Checklist
1. Confirm control-plane audit logs are enabled in all regions and protected from modification.
2. Check data-plane logs for sensitive stores and access logs for buckets are enabled where supported.
3. Verify logs are centralized, access-controlled and retained per policy.
4. Confirm alerts exist for policy changes, key creation and log disabling.

## Safe Verification
- Confirm a test API call appears in audit logs with identity, source and time.
- Confirm log storage policies prevent service accounts from deleting logs.
- Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources.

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
1. Enable organization-wide audit logging with immutable storage.
2. Centralize logs and integrate with alerting.
3. Review coverage when new accounts and services are added.

## CWE and OWASP Mapping
- CWE-778: https://cwe.mitre.org/data/definitions/778.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-serverless-function-permissions`
- `cloud-security-cloud-key-management`
