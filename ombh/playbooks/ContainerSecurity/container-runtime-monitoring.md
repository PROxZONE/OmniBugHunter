---
id: container-security-container-runtime-monitoring
name: "Container Runtime Monitoring"
domain: ContainerSecurity
version: 1
severity: medium
description: "Reviews runtime monitoring for unexpected container behavior."
cwe: [CWE-778, CWE-1059]
owasp: [A05:2021]
tags: [runtime, monitoring, detection, container]
triggers: ["runtime security", "container monitoring", "process detection", "anomaly alerting"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/778.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Container Runtime Monitoring

## Overview
Runtime detection catches post-compromise activity such as shells, unexpected binaries and privilege changes.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: runtime security, container monitoring, process detection, anomaly alerting.

## Detection Checklist
1. Confirm runtime telemetry captures process execution, file changes and network connections for workloads.
2. Check alerts exist for shell spawns, sensitive file access, crypto-mining patterns and privilege escalation.
3. Verify alerts include pod, namespace, image digest and process context.
4. Confirm monitoring agents are protected from workload tampering.

## Safe Verification
- Trigger a safe test process event in a test pod and confirm it appears in runtime telemetry.
- Confirm an alert rule for a disallowed test binary fires.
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
1. Deploy runtime security monitoring with a tested baseline policy.
2. Alert on high-signal behaviors and integrate with incident response.
3. Verify monitoring health and coverage across nodes.

## CWE and OWASP Mapping
- CWE-778: https://cwe.mitre.org/data/definitions/778.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-helm-manifest-validation`
- `container-security-container-image-hardening`
