---
id: container-security-non-root-container-user
name: "Non-Root Container Execution"
domain: ContainerSecurity
version: 1
severity: medium
description: "Reviews container user, capabilities and privilege settings."
cwe: [CWE-250, CWE-269]
owasp: [A05:2021]
tags: [root, user, container, privilege]
triggers: ["non-root container", "run as user", "root container", "user namespace"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/250.html
  - https://cwe.mitre.org/data/definitions/269.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Non-Root Container Execution

## Overview
Running as root inside a container makes container breakout and host impact far more severe.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: non-root container, run as user, root container, user namespace.

## Detection Checklist
1. Confirm Dockerfile and orchestrator manifest set a non-root user and group.
2. Check privileged mode, host namespaces and added capabilities are not used without justification.
3. Verify read-only root filesystem and dropped capabilities where possible.
4. Confirm seccomp and AppArmor profiles are applied to workloads.

## Safe Verification
- Inspect running test container identity and capabilities and confirm non-root with dropped capabilities.
- Confirm privileged workloads are absent from production policy.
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
1. Set a numeric non-root user in the image and enforce via admission policy.
2. Drop all capabilities and add only required ones.
3. Use read-only filesystems and runtime security profiles.

## CWE and OWASP Mapping
- CWE-250: https://cwe.mitre.org/data/definitions/250.html
- CWE-269: https://cwe.mitre.org/data/definitions/269.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-kubernetes-rbac-review`
- `container-security-kubernetes-secrets-handling`
