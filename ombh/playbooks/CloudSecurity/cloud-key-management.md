---
id: cloud-security-cloud-key-management
name: "Cloud KMS and Key Policy"
domain: CloudSecurity
version: 1
severity: high
description: "Reviews cloud key management service configuration and key policies."
cwe: [CWE-320, CWE-284]
owasp: [A05:2021]
tags: [kms, keys, policy, rotation]
triggers: ["cloud kms", "key policy", "key rotation", "encryption key access"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/320.html
  - https://cwe.mitre.org/data/definitions/284.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Cloud KMS and Key Policy

## Overview
KMS keys protect the rest of the data estate and need tight policies, rotation and monitoring.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: cloud kms, key policy, key rotation, encryption key access.

## Detection Checklist
1. Confirm key policies grant decrypt and encrypt only to required principals with separation of duties.
2. Check automated rotation is enabled and key deletion requires a waiting period.
3. Verify keys are per environment and data classification.
4. Confirm key usage is logged and alerts fire on policy changes.

## Safe Verification
- Inspect a test key policy and confirm no broad principal has full control without approval.
- Confirm a test principal without policy access is denied encryption.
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
1. Use dedicated keys and least-privilege policies with approval for key policy changes.
2. Enable rotation and protection against accidental deletion.
3. Audit key use and review policies regularly.

## CWE and OWASP Mapping
- CWE-320: https://cwe.mitre.org/data/definitions/320.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-public-storage-policy-audit`
- `cloud-security-cloud-secret-injection`
