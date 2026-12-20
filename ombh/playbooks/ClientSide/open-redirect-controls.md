---
id: client-side-open-redirect-controls
name: "Open Redirect Controls"
domain: ClientSide
version: 1
severity: medium
description: "Reviews redirect and return-URL parameters for destination validation."
cwe: [CWE-601, CWE-113]
owasp: [A05:2021]
tags: [redirect, url, allowlist, navigation]
triggers: ["open redirect", "redirect parameter", "return url", "url allowlist"]
safe_testing: "Use a local test page and browser with harmless marker strings; confirm encoding and policy enforcement without affecting other users."
references:
  - https://cwe.mitre.org/data/definitions/601.html
  - https://cwe.mitre.org/data/definitions/113.html
  - https://owasp.org/Top10/A05_2021-Security_Misconfiguration/
---

# Open Redirect Controls

## Overview
Unvalidated redirect targets are used in phishing and can chain with token leakage.

## When to Use
- During secure design, code review or threat modeling for ClientSide controls.
- When triaging reports or scanner findings related to: open redirect, redirect parameter, return url, url allowlist.

## Detection Checklist
1. Confirm redirect targets are validated against an allowlist of relative paths or trusted hosts.
2. Check absolute URLs, scheme-relative URLs and control characters are rejected.
3. Verify return URLs cannot point to attacker-controlled domains or internal metadata paths.
4. Confirm redirects do not include sensitive tokens in query parameters.

## Safe Verification
- Submit a test return URL pointing to an external test host and confirm it is rejected or mapped to a safe default.
- Confirm allowed relative test paths still work.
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
1. Map redirect destinations through a server-side allowlist or fixed route names.
2. Reject external URLs unless explicitly configured.
3. Never append tokens or sensitive data to redirect URLs.

## CWE and OWASP Mapping
- CWE-601: https://cwe.mitre.org/data/definitions/601.html
- CWE-113: https://cwe.mitre.org/data/definitions/113.html
- OWASP A05:2021 Security Misconfiguration: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/

## Related Skills
- `client-side-client-side-route-guards`
- `client-side-frontend-dependency-review`
