---
id: dependency-supply-chain-third-party-script-review
name: "Third-Party Script and CDN Review"
domain: DependencySupplyChain
version: 1
severity: medium
description: "Reviews external scripts, widgets and CDN dependencies loaded by applications."
cwe: [CWE-829, CWE-1104]
owasp: [A06:2021]
tags: [third-party, scripts, cdn, review]
triggers: ["third-party scripts", "cdn review", "external content", "script inventory"]
safe_testing: "Review manifests, lockfiles and build configuration in a local checkout; verify integrity without installing untrusted packages."
references:
  - https://cwe.mitre.org/data/definitions/829.html
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/
---

# Third-Party Script and CDN Review

## Overview
External scripts run with full page privileges and can change without notice.

## When to Use
- During secure design, code review or threat modeling for DependencySupplyChain controls.
- When triaging reports or scanner findings related to: third-party scripts, cdn review, external content, script inventory.

## Detection Checklist
1. Confirm every external script and widget has an owner, purpose and review date.
2. Check scripts are loaded with Subresource Integrity and pinned versions where supported.
3. Verify sensitive pages do not depend on unnecessary third-party code.
4. Confirm Content-Security-Policy restricts script sources and third-party iframes.

## Safe Verification
- Compare loaded external resources against the approved inventory and flag unknown origins.
- Confirm SRI hashes are present and valid on test pages.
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
1. Maintain an approved third-party inventory with review expiry.
2. Host critical libraries yourself or pin with SRI.
3. Use CSP and sandboxed iframes to limit third-party access.

## CWE and OWASP Mapping
- CWE-829: https://cwe.mitre.org/data/definitions/829.html
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A06:2021 Vulnerable and Outdated Components: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/

## Related Skills
- `dependency-supply-chain-dependency-vulnerability-scanning`
- `dependency-supply-chain-lockfile-integrity`
