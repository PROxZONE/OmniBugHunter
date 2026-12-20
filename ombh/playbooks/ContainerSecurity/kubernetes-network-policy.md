---
id: container-security-kubernetes-network-policy
name: "Kubernetes Network Policy"
domain: ContainerSecurity
version: 1
severity: medium
description: "Reviews Kubernetes network policies and segmentation between workloads."
cwe: [CWE-923, CWE-284]
owasp: [A05:2021]
tags: [network, policy, kubernetes, isolation]
triggers: ["kubernetes network policy", "pod network", "namespace isolation", "default deny"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/923.html
  - https://cwe.mitre.org/data/definitions/284.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Kubernetes Network Policy

## Overview
Without network policies all pods can reach each other and sensitive services.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: kubernetes network policy, pod network, namespace isolation, default deny.

## Detection Checklist
1. Confirm default-deny ingress and egress policies exist per namespace.
2. Check rules allow only required flows between labeled workloads and ports.
3. Verify egress to metadata and external networks is restricted for sensitive workloads.
4. Confirm DNS and monitoring flows are explicitly allowed.

## Safe Verification
- Inspect policies in a test namespace and confirm a test pod cannot reach an unrelated pod port.
- Confirm default deny applies to new pods.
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
1. Apply default-deny NetworkPolicies and allow specific flows by label.
2. Restrict egress and block metadata addresses.
3. Test connectivity policies in staging and review on workload changes.

## CWE and OWASP Mapping
- CWE-923: https://cwe.mitre.org/data/definitions/923.html
- CWE-284: https://cwe.mitre.org/data/definitions/284.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-container-runtime-monitoring`
- `container-security-helm-manifest-validation`
