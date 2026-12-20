---
id: client-side-clickjacking-framing
name: "Clickjacking and Frame Ancestors"
domain: ClientSide
version: 1
severity: medium
description: "Reviews framing protections for pages and embedded content."
cwe: [CWE-1021]
owasp: [A05:2021]
tags: [framing, clickjacking, headers, iframe]
triggers: ["clickjacking", "frame ancestors", "x-frame-options", "iframe protection"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/1021.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Clickjacking and Frame Ancestors

## Overview
Pages that can be framed by other sites are exposed to clickjacking and UI redressing.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: clickjacking, frame ancestors, x-frame-options, iframe protection.

## Detection Checklist
1. Confirm CSP frame-ancestors or X-Frame-Options restricts embedding to trusted origins.
2. Check sensitive actions require liveness or confirmation that cannot be tricked through a frame.
3. Verify pages that intentionally allow embedding validate the embedding origin.
4. Confirm error and authentication pages also send frame protections.

## Safe Verification
- Fetch frame headers on test pages and confirm untrusted framing is blocked.
- Confirm an approved embedding origin is allowed when configured.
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
1. Set frame-ancestors none or a specific allowlist and X-Frame-Options DENY as a fallback.
2. Require user confirmation for sensitive actions.
3. Test framing protections across all routes.

## CWE and OWASP Mapping
- CWE-1021: https://cwe.mitre.org/data/definitions/1021.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-sri-subresource-integrity`
- `client-side-open-redirect-controls`
