---
id: auth-oauth-oidc-flows
name: "OAuth 2.0 and OIDC Flow Security"
domain: Auth
version: 1
severity: high
description: "Reviews OAuth and OpenID Connect flows for redirect matching, state binding and PKCE."
cwe: [CWE-287, CWE-522]
owasp: [A07:2021]
tags: [oauth, oidc, redirect-uri, pkce, state]
triggers: ["oauth flow", "openid connect", "redirect uri", "pkce", "state parameter"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/287.html
  - https://cwe.mitre.org/data/definitions/522.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# OAuth 2.0 and OIDC Flow Security

## Overview
OAuth clients and authorization servers fail when redirect URIs are loosely matched or authorization code interception is not prevented.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: oauth flow, openid connect, redirect uri, pkce.

## Detection Checklist
1. Confirm redirect URIs are exact-matched and reject wildcards, open redirectors and fragments.
2. Check state and nonce are present, session-bound and verified on callback.
3. Verify PKCE with S256 is required for public clients and codes are single-use and short-lived.
4. Confirm tokens are validated for issuer, audience, signature and expiry.

## Safe Verification
- Register a test client and confirm a modified redirect URI or missing state is rejected.
- Verify an authorization code cannot be exchanged twice.
- Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts.

## Evidence and Redaction
- Record status codes, header names, configuration keys and redacted snippets only; replace tokens, cookies, personal data and secret values with placeholders.
- Keep request volume and scope bounded, use dedicated test accounts and stop when the expected control behavior is observed.

## Severity Rubric
- Default rating: high.
- Critical: direct account, data or infrastructure takeover with no special access.
- High: sensitive data exposure or privilege escalation with ordinary user access.
- Medium: weakens a defense-in-depth control and needs a realistic precondition.
- Low: informational or requires unlikely conditions to matter.

## Remediation
1. Use exact redirect URI allowlists and reject userinfo or fragment components.
2. Require PKCE and validate state and nonce server-side.
3. Keep tokens out of URLs and logs and rotate refresh tokens on use.

## CWE and OWASP Mapping
- CWE-287: https://cwe.mitre.org/data/definitions/287.html
- CWE-522: https://cwe.mitre.org/data/definitions/522.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-saml-assertion-validation`
- `auth-jwt-validation`
