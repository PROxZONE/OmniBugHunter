---
id: container-security-kubernetes-rbac-review
name: "Kubernetes RBAC Review"
domain: ContainerSecurity
version: 1
severity: high
description: "Reviews Kubernetes roles, bindings and service accounts for excessive permissions."
cwe: [CWE-269, CWE-863]
owasp: [A05:2021]
tags: [kubernetes, rbac, roles, permissions]
triggers: ["kubernetes rbac", "cluster admin", "service account", "namespace permissions"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/269.html
  - https://cwe.mitre.org/data/definitions/863.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Kubernetes RBAC Review

## Overview
Broad cluster roles and default service accounts let compromised pods control the cluster.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: kubernetes rbac, cluster admin, service account, namespace permissions.

## Detection Checklist
1. Confirm service accounts are per workload and not bound to cluster-admin or wildcard verbs.
2. Check role bindings are namespace-scoped where possible.
3. Verify secrets, pods exec and token creation permissions are restricted.
4. Confirm default service accounts have automount disabled where unused.

## Safe Verification
- Review a test service account and confirm it cannot list secrets or create pods outside its namespace.
- Confirm anonymous and unauthenticated access is disabled.
- Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies.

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
1. Create least-privilege namespaced roles and dedicated service accounts.
2. Disable automounting of tokens and use projected short-lived tokens.
3. Audit RBAC changes and run policy checks in CI.

## CWE and OWASP Mapping
- CWE-269: https://cwe.mitre.org/data/definitions/269.html
- CWE-863: https://cwe.mitre.org/data/definitions/863.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-kubernetes-secrets-handling`
- `container-security-container-escape-surface`
