---
id: client-side-third-party-tag-governance
name: "Third-Party Script Governance"
domain: ClientSide
version: 1
severity: medium
description: "Reviews tag management and vendor script loading controls."
cwe: [CWE-829, CWE-1104]
owasp: [A05:2021]
tags: [third-party, tags, governance, scripts]
triggers: ["third party tags", "tag manager", "script governance", "vendor script"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/829.html
  - https://cwe.mitre.org/data/definitions/1104.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Third-Party Script Governance

## Overview
Tag managers can load arbitrary scripts at runtime with access to page data.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: third party tags, tag manager, script governance, vendor script.

## Detection Checklist
1. Confirm tag manager access is restricted with MFA, change review and audit logs.
2. Check tags are limited to approved vendors and reviewed on a schedule.
3. Verify tags do not read sensitive fields or set broad cookies.
4. Confirm a Content-Security-Policy constrains loaded script origins.

## Safe Verification
- Review active tags and published versions in a test container and compare against the approved list.
- Confirm CSP blocks an unapproved test script origin.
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
1. Restrict and audit tag manager permissions with two-person review.
2. Pin script versions and load with SRI where possible.
3. Constrain tags with CSP and data layer allowlists.

## CWE and OWASP Mapping
- CWE-829: https://cwe.mitre.org/data/definitions/829.html
- CWE-1104: https://cwe.mitre.org/data/definitions/1104.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-clickjacking-framing`
- `client-side-sri-subresource-integrity`
