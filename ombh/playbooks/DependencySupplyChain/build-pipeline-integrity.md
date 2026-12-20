---
id: dependency-supply-chain-build-pipeline-integrity
name: "Build Pipeline Integrity"
domain: DependencySupplyChain
version: 1
severity: high
description: "Reviews CI/CD pipeline definitions for untrusted code execution and secret exposure."
cwe: [CWE-494, CWE-1357]
owasp: [A06:2021]
tags: [ci, pipeline, build, integrity]
triggers: ["build pipeline integrity", "ci security", "pipeline tampering", "build provenance"]
safe_testing: "Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages."
references:
  - https://cwe.mitre.org/data/definitions/494.html
  - https://cwe.mitre.org/data/definitions/1357.html
  - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

# Build Pipeline Integrity

## Overview
Pipelines run with production credentials and can be modified through pull requests from forks or contributors.

## When to Use
- During secure design, code review or threat modeling for DependencySupplyChain controls.
- When triaging reports or scanner findings related to: build pipeline integrity, ci security, pipeline tampering, build provenance.

## Detection Checklist
1. Confirm untrusted pull requests do not receive production secrets and require approval for workflows.
2. Check workflow definitions use pinned action versions and least-privilege tokens.
3. Verify protected branches and required reviews prevent unreviewed pipeline changes.
4. Confirm build artifacts include provenance and are reproducible.

## Safe Verification
- Review workflow files for unpinned actions, broad permissions and secret exposure on pull request triggers.
- Confirm a fork-style test branch cannot read production secrets.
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
1. Set least-privilege permissions on workflow tokens and avoid secrets in pull request builds.
2. Pin third-party actions and use protected environments for deploys.
3. Generate and verify build provenance for release artifacts.

## CWE and OWASP Mapping
- CWE-494: https://cwe.mitre.org/data/definitions/494.html
- CWE-1357: https://cwe.mitre.org/data/definitions/1357.html
- OWASP A06:2021 Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/

## Related Skills
- `dependency-supply-chain-artifact-signing-verification`
- `dependency-supply-chain-dependency-update-policy`
