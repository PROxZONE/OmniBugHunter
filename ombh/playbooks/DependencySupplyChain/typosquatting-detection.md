---
id: dependency-supply-chain-typosquatting-detection
name: "Package Name and Typosquatting Review"
domain: DependencySupplyChain
version: 1
severity: high
description: "Reviews new package additions and names for typosquatting and dependency confusion risk."
cwe: [CWE-1357, CWE-1104]
owasp: [A06:2021]
tags: [typosquatting, package, review, provenance]
triggers: ["typosquatting", "package name review", "malicious dependency", "dependency confusion"]
safe_testing: "Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages."
references:
  - https://cwe.mitre.org/data/definitions/1357.html
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

# Package Name and Typosquatting Review

## Overview
Similar or internal-looking package names can pull attacker-controlled code into the build.

## When to Use
- During secure design, code review or threat modeling for DependencySupplyChain controls.
- When triaging reports or scanner findings related to: typosquatting, package name review, malicious dependency, dependency confusion.

## Detection Checklist
1. Confirm new dependencies are reviewed for maintainer history, download patterns and repository provenance before adoption.
2. Check scoped or internal package names use a configured private registry or namespace.
3. Verify package names are spelled exactly and checked against lockfile diffs.
4. Confirm automated tooling flags recently published and low-reputation packages.

## Safe Verification
- Review a recent dependency addition and confirm registry, repository and maintainer match the expected project.
- Confirm private package resolution cannot fall back to a public registry in a test config.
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
1. Require dependency review for new packages and lockfile changes.
2. Scope internal packages to a private registry and namespace.
3. Pin known-good versions and prefer established maintained libraries.

## CWE and OWASP Mapping
- CWE-1357: https://cwe.mitre.org/data/definitions/1357.html
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A06:2021 Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/

## Related Skills
- `dependency-supply-chain-software-composition-analysis`
- `dependency-supply-chain-build-pipeline-integrity`
