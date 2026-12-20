---
id: container-security-kubernetes-secrets-handling
name: "Kubernetes Secret Handling"
domain: ContainerSecurity
version: 1
severity: medium
description: "Reviews Kubernetes secret storage, access and injection into workloads."
cwe: [CWE-522, CWE-312]
owasp: [A05:2021]
tags: [kubernetes, secrets, storage, encryption]
triggers: ["kubernetes secrets", "secret encryption", "etcd secrets", "secret access"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/522.html
  - https://cwe.mitre.org/data/definitions/312.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Kubernetes Secret Handling

## Overview
Kubernetes secrets are base64-encoded by default and accessible to any principal with read rights.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: kubernetes secrets, secret encryption, etcd secrets, secret access.

## Detection Checklist
1. Confirm secrets at rest are encrypted with a managed key provider in etcd.
2. Check RBAC limits secret read and list permissions to required controllers only.
3. Verify secrets are injected as files or env vars from a secret manager and not committed to manifests.
4. Confirm service accounts cannot read arbitrary secrets.

## Safe Verification
- Review RBAC and encryption configuration in a test cluster and confirm secrets are encrypted and restricted.
- Confirm a test service account is denied secret list operations.
- Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies.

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
1. Enable envelope encryption with KMS and restrict secret access.
2. Use external secret operators or CSI drivers with short-lived credentials.
3. Audit secret access and avoid printing secrets in pod logs.

## CWE and OWASP Mapping
- CWE-522: https://cwe.mitre.org/data/definitions/522.html
- CWE-312: https://cwe.mitre.org/data/definitions/312.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-container-escape-surface`
- `container-security-dockerfile-security`
