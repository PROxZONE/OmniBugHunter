---
id: container-security-container-image-hardening
name: "Container Image Hardening"
domain: ContainerSecurity
version: 1
severity: medium
description: "Reviews container image contents and build practices for minimal attack surface."
cwe: [CWE-250, CWE-1104]
owasp: [A05:2021]
tags: [image, hardening, minimal, container]
triggers: ["container hardening", "minimal image", "image attack surface", "distroless"]
safe_testing: "Inspect local image metadata and test cluster manifests; apply changes only through reviewed configuration and policies."
references:
  - https://cwe.mitre.org/data/definitions/250.html
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Container Image Hardening

## Overview
Large images with shells, compilers and package managers give post-compromise tooling and expand vulnerabilities.

## When to Use
- During secure design, code review or threat modeling for ContainerSecurity controls.
- When triaging reports or scanner findings related to: container hardening, minimal image, image attack surface, distroless.

## Detection Checklist
1. Confirm images use minimal base layers with only runtime dependencies.
2. Check package managers, caches and build tools are removed from final stages.
3. Verify images are rebuilt regularly for base and system package updates.
4. Confirm image labels and metadata do not leak secrets or internal build paths.

## Safe Verification
- Inspect a test image and confirm no package manager or source build tools remain in the final layer.
- Confirm image scan reports no unpatched critical base packages.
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
1. Use multi-stage builds ending in a minimal runtime image.
2. Remove caches and temporary files in the same layer.
3. Automate image scans and rebuilds on base image updates.

## CWE and OWASP Mapping
- CWE-250: https://cwe.mitre.org/data/definitions/250.html
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `container-security-non-root-container-user`
- `container-security-kubernetes-rbac-review`
