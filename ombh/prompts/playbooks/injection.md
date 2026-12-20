---
name: injection
version: 2
task: playbook
description: "Injection testing: SQL, reflected XSS, SSTI, command, SSRF, open redirect, LDAP, NoSQL, XXE, CRLF, path traversal, XSLT and deserialization."
cwe: [CWE-89, CWE-79, CWE-1336, CWE-78, CWE-918, CWE-601, CWE-90, CWE-943, CWE-611, CWE-93, CWE-22, CWE-502]
owasp: [A03:2021, A10:2021, A01:2021, A08:2021]
tags: [injection, sqli, xss, ssti, cmdi, ssrf, open-redirect, ldap, nosql, xxe, crlf, path-traversal, xslt, deserialization]
bug_classes: [injection.*, redirect.open, ssrf.server_side_request, deserialization.*]
safe_testing: "Payloads are non-destructive, time-based commands use only a sleep, SSRF uses an in-process canary listener and never cloud metadata, and one confirmation per parameter is enough."
remediation_focus: "Parameterised queries, context-aware output encoding, allowlisted interpreters and egress destinations, and disabling external entities and unsafe deserialization."
---

## Overview
Injection findings must be confirmed with a controlled proof: a database error or time delay, the exact unencoded payload in an HTML response, a template result that differs from the baseline, a canary hit for SSRF, or a 3xx `Location` pointing at an external host for open redirect. Stop after one confirmed payload per parameter.

## Checklist
1. SQL injection: error-based first (`'`, `"`, `')`), then time-based (`SLEEP`, `pg_sleep`, `WAITFOR DELAY`) with a confirmation request and a baseline comparison.
2. Reflected XSS: unique marker with `<svg/onload=...>`; confirm the exact payload appears unencoded in an HTML response.
3. SSTI: `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`; expect `49` in the response but not the baseline.
4. Command injection: time-based only (`; sleep 3`). No destructive commands.
5. SSRF: point URL-like parameters at an in-process canary listener (`http://127.0.0.1:<port>/<token>`) and confirm the hit. Do not target cloud metadata as a scan destination.
6. Open redirect: `next`, `url`, `redirect`, `return`, `dest`, `continue` with an external host; verify the 3xx Location header.
7. LDAP and NoSQL injection: error-based or boolean-based probe with a baseline comparison; confirm the error or the changed result set.
8. XXE: an external-entity file read of a harmless local file (`/etc/hostname`) against XML-accepting endpoints; stop at the first proof.
9. Path traversal, CRLF header injection, XSLT injection and unsafe deserialization: use a harmless marker file or header and confirm it in the response.
10. Keep payloads non-destructive; one confirmation per parameter is enough.

## CWE / OWASP Mapping
| Weakness | CWE | OWASP Top 10:2021 |
|---|---|---|
| SQL injection | CWE-89 | A03 Injection |
| Reflected XSS | CWE-79 | A03 Injection |
| Server-side template injection | CWE-1336 | A03 Injection |
| OS command injection | CWE-78 | A03 Injection |
| SSRF | CWE-918 | A10 Server-Side Request Forgery |
| Open redirect | CWE-601 | A01 Broken Access Control |
| LDAP / NoSQL / XSLT injection | CWE-90, CWE-943, CWE-91 | A03 Injection |
| XXE / deserialization | CWE-611, CWE-502 | A05 Security Misconfiguration / A08 Software and Data Integrity Failures |
| CRLF / path traversal | CWE-93, CWE-22 | A03 Injection |

## Safe Verification Criteria
- One confirmation request per parameter; no bulk fuzzing of a live production target.
- Time-based checks rely on a measured delay against a baseline, never on a single slow response.
- SSRF targets only the scanner's in-process canary listener on loopback; never internal services or cloud metadata endpoints.
- Command injection payloads only sleep; never read, write or delete files and never open a reverse shell.
- XSS payloads use a harmless marker such as `alert(1)`; do not attempt to steal real user sessions.

## Evidence Redaction Checklist
- Redact `Authorization`, `Cookie`, `Set-Cookie`, CSRF tokens, API keys and session ids in captured requests and responses.
- Truncate response bodies to the fragment that proves the finding (error message, reflected payload, canary hit, Location header).
- Do not store dumped database rows, file contents beyond a harmless marker, or third-party personal data.

## Severity Rubric
| Severity | Criteria |
|---|---|
| Critical | SQL injection reading or writing sensitive tables, command injection, remote code execution via SSTI or deserialization. |
| High | Time-based blind SQL injection, SSRF reaching internal services, XXE file read, stored XSS affecting other users. |
| Medium | Reflected XSS, error-based SQL injection with limited visibility, SSTI without code execution, open redirect, LDAP injection. |
| Low | CRLF with no header splitting effect, path traversal limited to public files, reflected input with no executable context. |
| Info | Payload reflected but safely encoded or otherwise not exploitable. |

## Remediation Guidance
- Use parameterised queries and prepared statements for SQL, LDAP filters and NoSQL lookups.
- Apply context-aware output encoding and a strict Content-Security-Policy for XSS; never build templates from user input.
- Avoid shell invocation; pass argument arrays and allowlist values for command execution.
- Allowlist outbound hosts and schemes for SSRF, resolve DNS before the check and block private/link-local ranges and redirects.
- Redirect only to relative paths or an allowlisted set of hosts.
- Disable external entities and DTDs in XML parsers; avoid native object deserialization and validate types against a schema.
