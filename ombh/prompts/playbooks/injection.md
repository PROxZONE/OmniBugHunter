---
name: injection
version: 1
task: playbook
---
## Injection testing checklist
1. SQL injection: error-based first (`'`, `"`, `')`), then time-based (`SLEEP`, `pg_sleep`, `WAITFOR DELAY`) with a confirmation request and a baseline comparison.
2. Reflected XSS: unique marker with `<svg/onload=...>`; confirm the exact payload appears unencoded in an HTML response.
3. SSTI: `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`; expect `49` in the response but not the baseline.
4. Command injection: time-based only (`; sleep 3`). No destructive commands.
5. SSRF: point URL-like parameters at an in-process canary listener (`http://127.0.0.1:<port>/<token>`) and confirm the hit. Do not target cloud metadata as a scan destination.
6. Open redirect: `next`, `url`, `redirect`, `return`, `dest`, `continue` with an external host; verify the 3xx Location header.
7. Keep payloads non-destructive; one confirmation per parameter is enough.
