---
id: configuration-security-headers
name: "HTTP Security Headers"
domain: Configuration
version: 1
severity: medium
description: "Reviews HTTP response security headers across application routes."
cwe: [CWE-693, CWE-1021]
owasp: [A05:2021]
tags: [headers, csp, hsts, x-frame-options]
triggers: ["security headers", "content security policy", "hsts", "x-frame-options"]
safe_testing: "Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files."
references:
  - https://cwe.mitre.org/data/definitions/693.html
  - https://cwe.mitre.org/data/definitions/1021.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# HTTP Security Headers

## Overview
Security headers add browser-side defense in depth against framing, sniffing and script injection.

## When to Use
- During secure design, code review or threat modeling for Configuration controls.
- When triaging reports or scanner findings related to: security headers, content security policy, hsts, x-frame-options.

## Detection Checklist
1. Confirm Content-Security-Policy, X-Content-Type-Options, Referrer-Policy and frame protection headers are set.
2. Check HSTS is enabled on HTTPS with a sensible max-age.
3. Verify headers apply to error pages and static routes as well as the main app.
4. Confirm headers do not rely on deprecated X-XSS-Protection.

## Safe Verification
- Fetch headers from representative test routes including errors and confirm required policies are present.
- Confirm CSP has no unsafe-inline or wildcard sources unless documented.
- Inspect response headers and configuration in test deployments only; change settings through reviewed configuration files.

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
1. Set headers in one middleware or reverse proxy config with environment-specific CSP.
2. Use nonce or hash-based CSP for scripts.
3. Test headers in CI and review changes.

## CWE and OWASP Mapping
- CWE-693: https://cwe.mitre.org/data/definitions/693.html
- CWE-1021: https://cwe.mitre.org/data/definitions/1021.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `configuration-debug-mode-production`
- `configuration-directory-listing-defaults`
