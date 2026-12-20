---
id: container-security-container-image-scanning
name: "Container Image Scanning"
domain: ContainerSecurity
version: 1
severity: medium
description: "Reviews container image scanning in build and registry."
cwe: [CWE-1395, CWE-1104]
owasp: [A05:2021]
tags: [scan, image, vulnerabilities, registry]
triggers: ["image scanning", "container vulnerability", "registry scan", "image sbom"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/1395.html
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Container Image Scanning

## Overview
Images can ship vulnerable OS packages and libraries that are never scanned before deployment.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: image scanning, container vulnerability, registry scan, image sbom.

## Detection Checklist
1. Confirm images are scanned on build and on registry push against current advisories.
2. Check scan results block deployment of critical vulnerabilities under policy.
3. Verify base image updates trigger rebuilds and rescans.
4. Confirm runtime images are checked for drift from scanned digests.

## Safe Verification
- Run an image scan on a local build and confirm OS and language packages are covered.
- Confirm the deployment policy rejects a test image with known critical issues.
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
1. Scan images in CI and continuously in the registry.
2. Rebuild on patched base images and track vulnerability SLAs.
3. Deploy by immutable digest verified against scan results.

## CWE and OWASP Mapping
- CWE-1395: https://cwe.mitre.org/data/definitions/1395.html
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-kubernetes-network-policy`
- `container-security-container-runtime-monitoring`
