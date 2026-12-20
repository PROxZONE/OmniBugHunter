---
id: client-side-frontend-dependency-review
name: "Frontend Dependency Review"
domain: ClientSide
version: 1
severity: medium
description: "Reviews frontend package dependencies and bundle contents."
cwe: [CWE-1104, CWE-1395]
owasp: [A05:2021]
tags: [frontend, npm, dependencies, review]
triggers: ["frontend dependency review", "npm audit", "bundle dependency", "client library"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://cwe.mitre.org/data/definitions/1395.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Frontend Dependency Review

## Overview
Frontend dependency trees are large and vulnerable packages ship directly to users.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: frontend dependency review, npm audit, bundle dependency, client library.

## Detection Checklist
1. Confirm frontend dependencies are pinned with lockfiles and scanned for advisories.
2. Check unused and duplicate packages are removed and bundle size is monitored.
3. Verify build tooling is not shipped in production bundles unnecessarily.
4. Confirm package install scripts are reviewed and restricted in CI.

## Safe Verification
- Run dependency and bundle inspection on a test build and confirm known vulnerable versions are flagged.
- Confirm lockfile integrity is enforced in CI.
- Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users.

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
1. Scan frontend dependencies in CI and review automated updates.
2. Remove unused packages and track bundle contents.
3. Restrict install scripts and use trusted registries with lockfile verification.

## CWE and OWASP Mapping
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- CWE-1395: https://cwe.mitre.org/data/definitions/1395.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-dom-xss-sinks`
- `client-side-content-security-policy`
