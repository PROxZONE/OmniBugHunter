---
id: cloud-security-iam-least-privilege
name: "IAM Least Privilege"
domain: CloudSecurity
version: 1
severity: high
description: "Reviews cloud IAM policies, roles and service accounts for excessive permissions."
cwe: [CWE-269, CWE-732]
owasp: [A05:2021]
tags: [iam, permissions, least-privilege, roles]
triggers: ["iam least privilege", "wildcard permissions", "role review", "service account"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/269.html
  - https://cwe.mitre.org/data/definitions/732.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# IAM Least Privilege

## Overview
Wildcard and long-lived administrative permissions amplify the impact of any credential compromise.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: iam least privilege, wildcard permissions, role review, service account.

## Detection Checklist
1. Confirm policies grant specific actions and resources rather than wildcard administrator access.
2. Check human access uses federation with MFA and roles instead of long-lived keys.
3. Verify service accounts are per workload and permissions are reviewed.
4. Confirm unused roles, keys and permissions are removed.

## Safe Verification
- Review a representative role and confirm its permissions match documented duties.
- Confirm a test role is denied actions outside its scope.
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
1. Grant least privilege per workload with resource conditions and boundaries.
2. Remove long-lived access keys in favor of workload identity.
3. Run periodic access reviews and unused-permission analysis.

## CWE and OWASP Mapping
- CWE-269: https://cwe.mitre.org/data/definitions/269.html
- CWE-732: https://cwe.mitre.org/data/definitions/732.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-metadata-service-protection`
- `cloud-security-cloud-network-segmentation`
