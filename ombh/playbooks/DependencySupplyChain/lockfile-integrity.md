---
id: dependency-supply-chain-lockfile-integrity
name: "Lockfile Integrity and Pinning"
domain: DependencySupplyChain
version: 1
severity: medium
description: "Reviews lockfiles for deterministic versions and integrity hashes."
cwe: [CWE-494, CWE-1104]
owasp: [A06:2021]
tags: [lockfile, pinning, integrity, hashes]
triggers: ["lockfile integrity", "dependency pinning", "version lock", "hash verification"]
safe_testing: "Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages."
references:
  - https://cwe.mitre.org/data/definitions/494.html
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

# Lockfile Integrity and Pinning

## Overview
Unpinned or unverified dependencies can change silently between builds.

## When to Use
- During secure design, code review or threat modeling for DependencySupplyChain controls.
- When triaging reports or scanner findings related to: lockfile integrity, dependency pinning, version lock, hash verification.

## Detection Checklist
1. Confirm lockfiles are committed and used in CI with frozen install modes.
2. Check integrity hashes are present and verified by the package manager.
3. Verify private registries and overrides are explicitly configured and reviewed.
4. Confirm dependency updates go through reviewed pull requests.

## Safe Verification
- Run an install in frozen lockfile mode in a clean test environment and confirm it succeeds without resolution changes.
- Confirm a modified lockfile hash fails verification in a test fixture.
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
1. Commit lockfiles and use frozen installs in CI and production builds.
2. Require hash verification and review registry changes.
3. Group automated update pull requests with tests.

## CWE and OWASP Mapping
- CWE-494: https://cwe.mitre.org/data/definitions/494.html
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A06:2021 Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/

## Related Skills
- `dependency-supply-chain-typosquatting-detection`
- `dependency-supply-chain-software-composition-analysis`
