---
id: container-security-helm-manifest-validation
name: "Helm and Manifest Validation"
domain: ContainerSecurity
version: 1
severity: medium
description: "Reviews Kubernetes manifests and Helm charts for insecure defaults before deployment."
cwe: [CWE-16, CWE-250]
owasp: [A05:2021]
tags: [helm, manifest, kubernetes, validation]
triggers: ["helm validation", "kubernetes manifest", "policy as code", "yaml review"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/16.html
  - https://cwe.mitre.org/data/definitions/250.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Helm and Manifest Validation

## Overview
Permissions, security contexts and resource limits set incorrectly in templates affect every deployment.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: helm validation, kubernetes manifest, policy as code, yaml review.

## Detection Checklist
1. Confirm manifests set security contexts, non-root users, resource limits and probes.
2. Check RBAC, network policies and secret references are included with the workload.
3. Verify Helm values do not allow privileged mode or host mounts by default.
4. Confirm rendered manifests are validated by policy checks in CI.

## Safe Verification
- Render test charts and run policy checks that flag privileged containers, missing limits and wildcard roles.
- Confirm defaults pass the baseline.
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
1. Define secure defaults in shared chart templates and validate rendered output in CI.
2. Use admission policies as a backstop.
3. Review chart changes with the same rigor as application code.

## CWE and OWASP Mapping
- CWE-16: https://cwe.mitre.org/data/definitions/16.html
- CWE-250: https://cwe.mitre.org/data/definitions/250.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-container-image-hardening`
- `container-security-non-root-container-user`
