---
id: dependency-supply-chain-transitive-dependency-review
name: "Transitive Dependency Review"
domain: DependencySupplyChain
version: 1
severity: medium
description: "Reviews transitive dependency risk and pinned overrides."
cwe: [CWE-1104, CWE-1357]
owasp: [A06:2021]
tags: [transitive, dependencies, review, tree]
triggers: ["transitive dependency", "dependency tree", "nested package", "dependency graph"]
safe_testing: "Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages."
references:
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://cwe.mitre.org/data/definitions/1357.html
  - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

# Transitive Dependency Review

## Overview
Most of a dependency tree is transitive and can introduce vulnerable or duplicated packages.

## When to Use
- During secure design, code review or threat modeling for DependencySupplyChain controls.
- When triaging reports or scanner findings related to: transitive dependency, dependency tree, nested package, dependency graph.

## Detection Checklist
1. Confirm the full dependency graph is inspected for unexpected packages and duplicate versions.
2. Check overrides and resolutions are documented with reasons.
3. Verify unused or abandoned packages are removed.
4. Confirm licensing and provenance policies apply to transitive packages.

## Safe Verification
- Compare the resolved dependency tree against the expected allowlist and report unexpected packages.
- Confirm duplicate major versions are identified in the test build.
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
1. Minimize dependency count and remove unused packages.
2. Document and review overrides.
3. Apply vulnerability scanning and SBOM generation to the full tree.

## CWE and OWASP Mapping
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- CWE-1357: https://cwe.mitre.org/data/definitions/1357.html
- OWASP A06:2021 Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/

## Related Skills
- `dependency-supply-chain-container-base-image-provenance`
- `dependency-supply-chain-third-party-script-review`
