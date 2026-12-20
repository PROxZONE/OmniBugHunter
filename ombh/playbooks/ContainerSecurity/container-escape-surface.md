---
id: container-security-container-escape-surface
name: "Container Isolation Boundaries"
domain: ContainerSecurity
version: 1
severity: high
description: "Reviews isolation boundaries that limit the impact of a container compromise."
cwe: [CWE-653, CWE-250]
owasp: [A05:2021]
tags: [escape, isolation, container, kernel]
triggers: ["container isolation", "container escape", "kernel sharing", "namespace isolation"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/653.html
  - https://cwe.mitre.org/data/definitions/250.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Container Isolation Boundaries

## Overview
Shared kernel features and host mounts can let a compromised container reach the host or other tenants.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: container isolation, container escape, kernel sharing, namespace isolation.

## Detection Checklist
1. Confirm containers do not mount host paths, the container runtime socket or device files.
2. Check user namespaces, seccomp, AppArmor or SELinux profiles are enforced.
3. Verify kernel and runtime versions are patched and syscall exposure is minimized.
4. Confirm workloads handling untrusted input run on dedicated nodes or sandboxes.

## Safe Verification
- Inspect a test pod spec and confirm no hostPath mounts or privileged settings.
- Confirm seccomp and security context settings are applied in production policy.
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
1. Remove host mounts and runtime socket access.
2. Enforce restricted security contexts and runtime profiles via admission control.
3. Patch runtimes and isolate untrusted workloads on separate nodes.

## CWE and OWASP Mapping
- CWE-653: https://cwe.mitre.org/data/definitions/653.html
- CWE-250: https://cwe.mitre.org/data/definitions/250.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-dockerfile-security`
- `container-security-container-image-scanning`
