---
id: secure-development-threat-modeling
name: "Threat Modeling"
domain: SecureDevelopment
version: 1
severity: medium
description: "Reviews threat modeling practice for new and changed systems."
cwe: [CWE-1059, CWE-693]
owasp: [A04:2021]
tags: [threat-model, design, architecture, review]
triggers: ["threat modeling", "design review", "attack surface", "trust boundary"]
safe_testing: "Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems."
references:
  - https://cwe.mitre.org/data/definitions/1059.html
  - https://cwe.mitre.org/data/definitions/693.html
  - https://owasp.org/Top10/A04_2021-Insecure_Design/
---

# Threat Modeling

## Overview
Design-level analysis finds missing controls earlier and cheaper than post-release testing.

## When to Use
- During secure design, code review or threat modeling for SecureDevelopment controls.
- When triaging reports or scanner findings related to: threat modeling, design review, attack surface, trust boundary.

## Detection Checklist
1. Confirm new features and architecture changes undergo threat modeling with data flows and trust boundaries.
2. Check threats are prioritized by impact and mapped to controls and owners.
3. Verify assumptions and out-of-scope items are documented.
4. Confirm models are reviewed when architecture or data sensitivity changes.

## Safe Verification
- Review a test feature threat model and confirm it covers entry points, data stores, trust boundaries and mitigations.
- Confirm identified threats link to implemented controls or tracked risk.
- Review code, tests and pipeline configuration in a local checkout; run automated checks without targeting live systems.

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
1. Use a lightweight structured template for data flow, assets, actors and threats.
2. Record mitigations as code or configuration requirements.
3. Revisit models on major changes and after incidents.

## CWE and OWASP Mapping
- CWE-1059: https://cwe.mitre.org/data/definitions/1059.html
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- OWASP A04:2021 Insecure Design: https://owasp.org/Top10/A04_2021-Insecure_Design/

## Related Skills
- `secure-development-secure-code-review`
- `secure-development-security-unit-tests`
