---
name: servers
version: 1
task: playbook
description: "Web servers, application servers and the services behind them: versions, consoles, open services, TLS and DNS."
cwe: [CWE-1395, CWE-306, CWE-668, CWE-295, CWE-326, CWE-538]
owasp: [A02:2025, A03:2025, A04:2025]
tags: [server, tls, dns, admin-console, version, kev]
bug_classes: [component, component.*, exposure.*, crypto.tls, misconfig.*]
safe_testing: "Read-only questions on ports listed in the scope file; no default passwords, no exploit code, no load."
remediation_focus: "Patch attacked products first, take consoles and data services off the internet, and allow only TLS 1.2 and 1.3."
---

## Overview
Most real break-ins of public bodies start at a server product with a known bug or at a console that was never meant to be public. Work from the outside in: which product, which version, which doors are open, and what a stranger can do without a password.

## Checklist
1. Run `server_software`, `signatures`, `tls`, `exposed_files`, `backup_files` and `framework_debug` first; run `services` when the scope lists ports.
2. A version in a banner is a lead, not proof. Many vendors fix a bug without changing the version text. Keep `confidence` at `likely` until the owner confirms the patch level.
3. Sort by real danger: findings tagged `known-exploited` (CISA KEV) come first, whatever their CVSS score says.
4. For every console, note whether it only shows a login page or already gives data. Only the second one is critical.
5. On a second origin (another port), repeat the web checks there.
6. Look for dangling DNS names, missing DMARC and an expired `security.txt` with `takeover`, `domain` and `security_txt`.
7. Never try default or guessed passwords, and never send exploit code for a CVE.

## CWE / OWASP Mapping
| Weakness | CWE | OWASP Top 10:2025 |
|---|---|---|
| Product with known vulnerabilities | CWE-1395 | A03 Software Supply Chain Failures |
| Service or console without login | CWE-306 | A02 Security Misconfiguration |
| Old TLS version or weak cipher | CWE-326, CWE-327 | A04 Cryptographic Failures |
| Configuration or backup file in the web folder | CWE-538 | A02 Security Misconfiguration |

## Safe Verification Criteria
- One request that shows the product and version, and one that shows what is reachable, are enough evidence.
- Do not change settings, upload files or start jobs in a console, even if it is open.
- Stop and report at once when an open service shows personal or classified data; copy only the field names.

## Evidence Redaction Checklist
- Keep the version text, the page title and the response status; remove session cookies and tokens.
- Mask internal host names and account names that a console shows.

## Severity Rubric
| Severity | Criteria |
|---|---|
| Critical | A data service or console works without login, or a version is in the known-exploited list and confirmed. |
| High | Version matches a severe public bug, or a remote-administration port is open to the internet. |
| Medium | Console login page is public, old TLS version accepted, no DMARC. |
| Low | Certificate close to expiry, server without security contact. |
| Info | Product recognised without a version. |

## Remediation Guidance
- Install vendor updates for products in the known-exploited list first.
- Put consoles and data services behind a VPN or an allowlist, with login and encryption.
- Remove DNS records that point to services you no longer use.
