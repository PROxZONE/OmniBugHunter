---
id: client-side-sri-subresource-integrity
name: "Subresource Integrity"
domain: ClientSide
version: 1
severity: medium
description: "Reviews integrity verification for externally hosted scripts and styles."
cwe: [CWE-353, CWE-829]
owasp: [A05:2021]
tags: [sri, integrity, cdn, scripts]
triggers: ["subresource integrity", "script hash", "cdn integrity", "external script"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/353.html
  - https://cwe.mitre.org/data/definitions/829.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Subresource Integrity

## Overview
External resources can change or be compromised unless pinned with integrity hashes.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: subresource integrity, script hash, cdn integrity, external script.

## Detection Checklist
1. Confirm external scripts and styles use Subresource Integrity with strong hashes.
2. Check versions are pinned and hashes are generated from the approved artifact.
3. Verify self-hosted defaults are used for critical libraries.
4. Confirm SRI attributes cover dynamically loaded resources where possible.

## Safe Verification
- Inspect test page markup and confirm external resources include valid integrity and crossorigin attributes.
- Confirm a modified test file hash fails to load.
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
1. Pin external assets and include SRI hashes generated at build time.
2. Self-host critical libraries to reduce third-party exposure.
3. Verify hashes in build checks and refresh on approved upgrades.

## CWE and OWASP Mapping
- CWE-353: https://cwe.mitre.org/data/definitions/353.html
- CWE-829: https://cwe.mitre.org/data/definitions/829.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-open-redirect-controls`
- `client-side-client-side-route-guards`
