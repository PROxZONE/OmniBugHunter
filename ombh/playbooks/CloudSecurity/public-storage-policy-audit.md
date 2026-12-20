---
id: cloud-security-public-storage-policy-audit
name: "Public Access Policy Audit"
domain: CloudSecurity
version: 1
severity: high
description: "Reviews periodic auditing for public and anonymous access across storage and databases."
cwe: [CWE-732, CWE-284]
owasp: [A05:2021]
tags: [public, audit, policy, storage]
triggers: ["public access audit", "storage policy review", "anonymous access", "exposure scan"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/732.html
  - https://cwe.mitre.org/data/definitions/284.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Public Access Policy Audit

## Overview
Permissions drift over time and newly created resources may default to open access.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: public access audit, storage policy review, anonymous access, exposure scan.

## Detection Checklist
1. Confirm scheduled audits scan all buckets, disks, snapshots and databases for public access.
2. Check new resource defaults inherit deny-public organization policies.
3. Verify findings are routed to owners with fix deadlines.
4. Confirm remediation is verified by a rescan.

## Safe Verification
- Run a read-only public access audit in a test account and confirm findings map to actual policies.
- Confirm a deliberately public test bucket is flagged by the audit.
- Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources.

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
1. Enforce deny-public organization policies and encryption defaults.
2. Automate exposure scans and alert on new public resources.
3. Track remediation in a ticketing workflow and verify closure.

## CWE and OWASP Mapping
- CWE-732: https://cwe.mitre.org/data/definitions/732.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-cloud-secret-injection`
- `cloud-security-cloud-cost-abuse-guards`
