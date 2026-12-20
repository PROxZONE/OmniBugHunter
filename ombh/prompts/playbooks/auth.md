---
name: auth
version: 2
task: playbook
description: "Authentication testing: user enumeration, rate limiting, session fixation, cookie flags and JWT weaknesses."
cwe: [CWE-287, CWE-307, CWE-384, CWE-614, CWE-1004, CWE-347]
owasp: [A07:2021, A05:2021, A02:2021]
tags: [auth, login, session, jwt, enumeration, rate-limit, cookies]
bug_classes: [auth, auth.*]
safe_testing: "Use only the configured test identities; bounded bursts of 10-20 requests; never run credential stuffing, password spraying or default-credential guessing."
remediation_focus: "Uniform login responses and timing, server-side rate limits, session-id rotation on login, HttpOnly/Secure/SameSite cookies and strict JWT algorithm pinning."
---

## Overview
Authentication flaws let an attacker identify valid accounts, guess or reuse credentials, hijack a session or forge tokens. Test login, OTP, password-reset and session-handling endpoints with two or three requests per hypothesis and stop as soon as the behavior is clear.

## Checklist
1. User enumeration: compare "existing user + wrong password" against "unknown user + wrong password" (status, message, timing). Two requests per test are enough.
2. Rate limiting: bounded burst (10-20 requests) against login/OTP/reset; report only if no 429/503 appears.
3. Session fixation: set a known cookie before login; if the server keeps the same session id after login, report it.
4. Session cookie flags: HttpOnly, Secure, SameSite on session cookies; missing flags on a session cookie are medium/low.
5. JWT weaknesses: alg=none, weak HMAC secret, expired token accepted.
6. Never run credential stuffing, password spraying or default-credential guessing against a target.
7. Logout and password change: confirm that old session ids and previously issued tokens stop working.

## CWE / OWASP Mapping
| Weakness | CWE | OWASP Top 10:2021 |
|---|---|---|
| User enumeration | CWE-204, CWE-287 | A07 Identification and Authentication Failures |
| Missing rate limiting | CWE-307 | A07 Identification and Authentication Failures |
| Session fixation | CWE-384 | A07 Identification and Authentication Failures |
| Cookie without Secure / HttpOnly | CWE-614, CWE-1004 | A05 Security Misconfiguration |
| JWT signature not verified / weak key | CWE-347 | A02 Cryptographic Failures |

## Safe Verification Criteria
- Use only the identities configured in the scope file; do not create accounts or guess credentials.
- Rate-limit tests send at most 10-20 requests and stop immediately on 429/503.
- Report enumeration only when the difference is reproducible in both directions (known vs unknown user).
- Report JWT weaknesses only with a token the target itself issued or a token crafted from a configured test identity.

## Evidence Redaction Checklist
- Redact `Authorization`, `Cookie`, `Set-Cookie` values and any session id or JWT; keep only the header name and a marker such as `<redacted>`.
- Mask usernames and emails that are not the configured test identities.
- Keep request/response excerpts to the status line, relevant headers and the body fragment that proves the behavior.

## Severity Rubric
| Severity | Criteria |
|---|---|
| Critical | Authentication bypass without credentials (forged token accepted for an admin identity). |
| High | Session fixation that survives login, predictable session ids, JWT secret trivially recovered. |
| Medium | User enumeration, missing rate limit on login/OTP/reset, missing Secure/HttpOnly on a session cookie over HTTPS. |
| Low | Minor timing discrepancy with no reliable enumeration oracle, missing SameSite on a non-session cookie. |
| Info | Hardening observation without a demonstrated impact. |

## Remediation Guidance
- Return one generic message and comparable timing for unknown users, wrong passwords and locked accounts.
- Enforce rate limits and account lockouts server-side per account and per IP; return 429 with `Retry-After`.
- Issue a new session id on login and privilege change; expire it on logout and password reset.
- Set `HttpOnly`, `Secure` and `SameSite=Lax` or `Strict` on session cookies.
- Pin the JWT algorithm, verify signatures with a strong key, validate `exp`/`aud`/`iss`, and reject `alg=none`.
