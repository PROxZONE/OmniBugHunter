---
id: client-side-content-security-policy
name: "Content Security Policy"
domain: ClientSide
version: 1
severity: medium
description: "Reviews Content Security Policy design and enforcement."
cwe: [CWE-693, CWE-1021]
owasp: [A05:2021]
tags: [csp, headers, browser, script]
triggers: ["content security policy", "csp header", "nonce", "unsafe-inline"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/693.html
  - https://cwe.mitre.org/data/definitions/1021.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Content Security Policy

## Overview
A restrictive CSP limits the impact of script injection and data exfiltration.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: content security policy, csp header, nonce, unsafe-inline.

## Detection Checklist
1. Confirm a policy restricts default-src, script-src and object-src with no wildcard sources.
2. Check nonce or hash-based scripts are used instead of unsafe-inline and unsafe-eval.
3. Verify connect-src, img-src and frame-ancestors match required destinations.
4. Confirm report-only mode is not the only mode in production.

## Safe Verification
- Fetch the CSP header from test routes and confirm policy directives match the allowlist.
- Confirm a test inline script blocked by the policy is reported.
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
1. Deploy CSP with nonces and strict allowlists and enable frame-ancestors.
2. Add reporting endpoints that redact sensitive data.
3. Review policy changes and test in report-only before enforcement.

## CWE and OWASP Mapping
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- CWE-1021: https://cwe.mitre.org/data/definitions/1021.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-client-storage-exposure`
- `client-side-postmessage-origin-validation`
