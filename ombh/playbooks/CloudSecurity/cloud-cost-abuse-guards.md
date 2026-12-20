---
id: cloud-security-cloud-cost-abuse-guards
name: "Resource Abuse and Cost Guards"
domain: CloudSecurity
version: 1
severity: medium
description: "Reviews guards against resource abuse and unexpected cloud spend."
cwe: [CWE-770, CWE-400]
owasp: [A05:2021]
tags: [cost, abuse, budget, cloud]
triggers: ["cloud cost abuse", "resource exhaustion", "budget guard", "crypto mining"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/770.html
  - https://cwe.mitre.org/data/definitions/400.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Resource Abuse and Cost Guards

## Overview
Compromised or careless workloads can spin up expensive resources or make unbounded external calls.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: cloud cost abuse, resource exhaustion, budget guard, crypto mining.

## Detection Checklist
1. Confirm budget alerts and hard limits exist for accounts and services.
2. Check quotas limit creation of compute, GPU and egress-heavy resources.
3. Verify workloads have rate and size limits on external calls and storage.
4. Confirm anomaly detection alerts on spend spikes and unusual regions or instance types.

## Safe Verification
- Review quotas and budget settings in a test account and confirm alerts route to owners.
- Confirm a test quota blocks creation beyond the configured maximum.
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
1. Set service quotas and budget alerts with escalation.
2. Apply response and egress limits in applications and gateways.
3. Monitor spend and resource creation anomalies continuously.

## CWE and OWASP Mapping
- CWE-770: https://cwe.mitre.org/data/definitions/770.html
- CWE-400: https://cwe.mitre.org/data/definitions/400.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-storage-bucket-exposure`
- `cloud-security-iam-least-privilege`
