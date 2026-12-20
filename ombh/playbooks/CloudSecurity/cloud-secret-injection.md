---
id: cloud-security-cloud-secret-injection
name: "Cloud Workload Secret Injection"
domain: CloudSecurity
version: 1
severity: medium
description: "Reviews how cloud workloads obtain secrets and service credentials at runtime."
cwe: [CWE-522, CWE-798]
owasp: [A05:2021]
tags: [secrets, workload, injection, cloud]
triggers: ["workload secret injection", "secret manager cloud", "runtime secret", "service account secret"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/522.html
  - https://cwe.mitre.org/data/definitions/798.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Cloud Workload Secret Injection

## Overview
Baked-in secrets and overly broad workload identities turn small code access into cloud access.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: workload secret injection, secret manager cloud, runtime secret, service account secret.

## Detection Checklist
1. Confirm workloads obtain secrets at runtime through workload identity or a secret manager.
2. Check service account tokens have short lifetimes and minimal scopes.
3. Verify secrets are not stored in instance user data, container environment files or CI artifacts.
4. Confirm access to secrets is audited and scoped per workload.

## Safe Verification
- Inspect a test workload specification and confirm no static secrets appear in user data or environment files.
- Confirm the workload identity can read only its allowed secret.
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
1. Use workload identity federation and short-lived tokens.
2. Inject secrets through the platform secret store with scoped access.
3. Remove static credentials and rotate anything previously embedded.

## CWE and OWASP Mapping
- CWE-522: https://cwe.mitre.org/data/definitions/522.html
- CWE-798: https://cwe.mitre.org/data/definitions/798.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-cloud-cost-abuse-guards`
- `cloud-security-storage-bucket-exposure`
