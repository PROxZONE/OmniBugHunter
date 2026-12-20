---
name: auth
version: 1
task: playbook
---
## Authentication checklist
1. User enumeration: compare "existing user + wrong password" against "unknown user + wrong password" (status, message, timing). Two requests per test are enough.
2. Rate limiting: bounded burst (10-20 requests) against login/OTP/reset; report only if no 429/503 appears.
3. Session fixation: set a known cookie before login; if the server keeps the same session id after login, report it.
4. Session cookie flags: HttpOnly, Secure, SameSite on session cookies; missing flags on a session cookie are medium/low.
5. JWT weaknesses: alg=none, weak HMAC secret, expired token accepted.
6. Never run credential stuffing, password spraying or default-credential guessing against a target.
