---
id: dependency-supply-chain-container-base-image-provenance
name: "Container Base Image Provenance"
domain: DependencySupplyChain
version: 1
severity: medium
description: "Reviews container base image sources, pinning and update process."
cwe: [CWE-1357, CWE-1104]
owasp: [A06:2021]
tags: [base-image, container, provenance, image]
triggers: ["base image provenance", "container image trust", "minimal image", "image digest"]
safe_testing: "Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages."
references:
  - https://cwe.mitre.org/data/definitions/1357.html
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

# Container Base Image Provenance

## Overview
Unpinned or unverifiable base images can introduce malware, drift and unpatched packages.

## When to Use
- During secure design, code review or threat modeling for DependencySupplyChain controls.
- When triaging reports or scanner findings related to: base image provenance, container image trust, minimal image, image digest.

## Detection Checklist
1. Confirm base images come from trusted registries and are pinned by digest.
2. Check images are minimal and rebuilt regularly to pick up patches.
3. Verify image pull policies and registry access controls are set.
4. Confirm image provenance and signatures are verified where supported.

## Safe Verification
- Inspect image metadata and confirm digest pinning and trusted registry.
- Confirm a local build uses the expected base digest.
- Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages.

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
1. Pin base images by digest and rebuild on a schedule and on base updates.
2. Use minimal distroless or slim images with only required packages.
3. Enforce registry allowlists and signature verification in admission policy.

## CWE and OWASP Mapping
- CWE-1357: https://cwe.mitre.org/data/definitions/1357.html
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A06:2021 Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/

## Related Skills
- `dependency-supply-chain-third-party-script-review`
- `dependency-supply-chain-dependency-vulnerability-scanning`
