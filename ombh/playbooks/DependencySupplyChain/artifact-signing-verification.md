---
id: dependency-supply-chain-artifact-signing-verification
name: "Artifact Signing and Verification"
domain: DependencySupplyChain
version: 1
severity: high
description: "Reviews signing and verification of build artifacts, images and packages."
cwe: [CWE-345, CWE-494]
owasp: [A06:2021]
tags: [signing, artifact, provenance, release]
triggers: ["artifact signing", "release verification", "provenance", "supply chain signature"]
safe_testing: "Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages."
references:
  - https://cwe.mitre.org/data/definitions/345.html
  - https://cwe.mitre.org/data/definitions/494.html
  - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

# Artifact Signing and Verification

## Overview
Signed artifacts prove origin and integrity when verification is required before deployment.

## When to Use
- During secure design, code review or threat modeling for DependencySupplyChain controls.
- When triaging reports or scanner findings related to: artifact signing, release verification, provenance, supply chain signature.

## Detection Checklist
1. Confirm release artifacts and container images are signed with a managed key in CI.
2. Check deployment and install paths verify signatures before running artifacts.
3. Verify signing keys are isolated from build workers and rotation is supported.
4. Confirm unsigned or modified artifacts are rejected.

## Safe Verification
- Verify a test artifact signature with the public key and confirm a modified artifact fails.
- Confirm the deployment policy rejects unsigned test images.
- Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages.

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
1. Sign artifacts automatically after build with a dedicated signing service.
2. Enforce signature verification at deploy and install boundaries.
3. Protect signing keys with hardware or managed key services and audit use.

## CWE and OWASP Mapping
- CWE-345: https://cwe.mitre.org/data/definitions/345.html
- CWE-494: https://cwe.mitre.org/data/definitions/494.html
- OWASP A06:2021 Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/

## Related Skills
- `dependency-supply-chain-dependency-update-policy`
- `dependency-supply-chain-transitive-dependency-review`
