---
id: dependency-supply-chain-software-composition-analysis
name: "Software Composition Analysis"
domain: DependencySupplyChain
version: 1
severity: medium
description: "Reviews SBOM generation and component inventory across artifacts."
cwe: [CWE-1104, CWE-1059]
owasp: [A06:2021]
tags: [sbom, composition, inventory, license]
triggers: ["software composition analysis", "sbom", "dependency inventory", "license risk"]
safe_testing: "Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages."
references:
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

# Software Composition Analysis

## Overview
Without a current SBOM you cannot quickly determine whether a newly disclosed library affects production.

## When to Use
- During secure design, code review or threat modeling for DependencySupplyChain controls.
- When triaging reports or scanner findings related to: software composition analysis, sbom, dependency inventory, license risk.

## Detection Checklist
1. Confirm an SBOM is generated for every release in a standard format and stored with the artifact.
2. Check SBOM includes transitive and container packages with versions and identifiers.
3. Verify component inventory can be queried by package and version.
4. Confirm SBOM files are access-controlled and reproducible.

## Safe Verification
- Generate an SBOM for a test build and confirm every direct and transitive dependency appears with a version.
- Query the inventory for a known test package and confirm matches.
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
1. Generate SBOMs automatically in the build pipeline and attach them to releases.
2. Maintain a searchable inventory for incident response.
3. Review licensing and component provenance alongside vulnerabilities.

## CWE and OWASP Mapping
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- OWASP A06:2021 Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/

## Related Skills
- `dependency-supply-chain-build-pipeline-integrity`
- `dependency-supply-chain-artifact-signing-verification`
