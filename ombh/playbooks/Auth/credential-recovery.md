---
id: auth-credential-recovery
name: "Credential Recovery Flows"
domain: Auth
version: 1
severity: high
description: "Reviews password reset and account recovery for token strength, binding and expiry."
cwe: [CWE-640]
owasp: [A07:2021]
tags: [password-reset, recovery, token, expiry]
triggers: ["password reset", "forgot password", "recovery token", "reset link"]
safe_testing: "Use dedicated test accounts and bounded request counts; never attempt credential guessing or account takeover against real accounts."
references:
  - https://cwe.mitre.org/data/definitions/640.html
  - https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/
---

# Credential Recovery Flows

## Overview
Recovery flows become an account takeover path when tokens are predictable, long-lived, reusable or not bound to the requester.

## When to Use
- During secure design, code review or threat modeling for Auth controls.
- When triaging reports or scanner findings related to: password reset, forgot password, recovery token, reset link.

## Detection Checklist
1. Confirm reset tokens use a cryptographically secure generator with at least 128 bits of entropy.
2. Check tokens are single-use, short-lived and invalidated after use or password change.
3. Verify reset links do not leak tokens through referrer headers or third-party resources.
4. Confirm error responses do not reveal whether the account exists.

## Safe Verification
- Request a reset for a test account and confirm the token works once then fails after expiry or a newer request.
- Confirm outstanding tokens are revoked after a successful reset.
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
1. Store only a hash of recovery tokens with expiry and single-use state.
2. Bind tokens to the account and require re-authentication for sensitive changes.
3. Notify owners of reset requests and completed resets.

## CWE and OWASP Mapping
- CWE-640: https://cwe.mitre.org/data/definitions/640.html
- OWASP A07:2021 Identification and Authentication Failures: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

## Related Skills
- `auth-oauth-oidc-flows`
- `auth-saml-assertion-validation`
