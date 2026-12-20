---
id: cloud-security-metadata-service-protection
name: "Instance Metadata Service Protection"
domain: CloudSecurity
version: 1
severity: high
description: "Reviews protection of cloud instance metadata endpoints from server-side request access."
cwe: [CWE-918, CWE-306]
owasp: [A05:2021]
tags: [metadata, ssrf, cloud, imds]
triggers: ["metadata service protection", "imdsv2", "instance metadata", "ssrf cloud"]
safe_testing: "Review read-only configuration and policies in a test account; do not create, delete or expose real cloud resources."
references:
  - https://cwe.mitre.org/data/definitions/918.html
  - https://cwe.mitre.org/data/definitions/306.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Instance Metadata Service Protection

## Overview
Metadata endpoints can hand out temporary cloud credentials to server-side request flaws.

## When to Use
- During secure design, code review or threat modeling for CloudSecurity controls.
- When triaging reports or scanner findings related to: metadata service protection, imdsv2, instance metadata, ssrf cloud.

## Detection Checklist
1. Confirm metadata service requires session tokens or strong headers where the platform supports it.
2. Check workloads use identity roles with minimal permissions and hop limits.
3. Verify egress controls block access from unintended processes or containers.
4. Confirm application fetchers block link-local and metadata addresses.

## Safe Verification
- Inspect metadata service settings in a test instance and confirm token requirement is enforced.
- Confirm a local canary fetch to the metadata address is blocked by policy.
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
1. Enforce hardened metadata access mode and small hop limits.
2. Separate network namespaces and egress policies for workloads.
3. Combine SSRF allowlists with platform metadata protections and monitor credential use.

## CWE and OWASP Mapping
- CWE-918: https://cwe.mitre.org/data/definitions/918.html
- CWE-306: https://cwe.mitre.org/data/definitions/306.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `cloud-security-cloud-network-segmentation`
- `cloud-security-cloud-logging-audit`
