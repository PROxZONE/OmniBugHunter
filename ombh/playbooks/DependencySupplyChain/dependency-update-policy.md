---
id: dependency-supply-chain-dependency-update-policy
name: "Dependency Update Policy"
domain: DependencySupplyChain
version: 1
severity: medium
description: "Reviews how dependencies and runtimes are kept current."
cwe: [CWE-1104]
owasp: [A06:2021]
tags: [updates, patching, policy, cadence]
triggers: ["dependency update policy", "patch cadence", "update cadence", "maintenance"]
safe_testing: "Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages."
references:
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

# Dependency Update Policy

## Overview
Stale dependencies accumulate risk and become expensive to upgrade during incidents.

## When to Use
- During secure design, code review or threat modeling for DependencySupplyChain controls.
- When triaging reports or scanner findings related to: dependency update policy, patch cadence, update cadence, maintenance.

## Detection Checklist
1. Confirm a patch cadence exists for security updates with defined timelines by severity.
2. Check automated update tooling proposes changes with tests.
3. Verify runtimes, base images and system packages follow the same or stricter cadence.
4. Confirm end-of-life components have migration plans.

## Safe Verification
- Review the age of key dependencies and confirm security updates are applied within policy.
- Confirm the automated update job runs and reports results.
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
1. Automate dependency updates with grouped pull requests and CI tests.
2. Track end-of-life dates for frameworks and runtimes.
3. Measure time-to-patch and escalate overdue security updates.

## CWE and OWASP Mapping
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A06:2021 Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/

## Related Skills
- `dependency-supply-chain-transitive-dependency-review`
- `dependency-supply-chain-container-base-image-provenance`
