# Check coverage

OmniBugHunter runs 33 deterministic checks. Each check has a stable name (used with `--checks`), a bug class, a CWE and offline unit tests.

## Built-in checks

| Check | Bug class | Risk | CWE | What it detects |
|---|---|---|---|---|
| `sqli` | `injection.sqli` | active | CWE-89 | Error-based SQL injection and time-based blind SQLi |
| `xss` | `injection.xss` | active | CWE-79 | Reflected XSS in query and form parameters |
| `ssti` | `injection.ssti` | active | CWE-1336 | Server-side template injection with arithmetic probes |
| `cmdi` | `injection.cmdi` | active | CWE-78 | Time-based OS command injection |
| `ssrf` | `injection.ssrf` | active | CWE-918 | SSRF confirmed with an in-process loopback canary |
| `open_redirect` | `redirect.open` | active | CWE-601 | Unvalidated redirects to external hosts |
| `idor` | `access_control.idor` | active | CWE-639 | Two-identity BOLA / IDOR on object endpoints |
| `jwt` | `auth.jwt` | safe | CWE-347 | `alg=none`, weak HS256 secrets, expired-token acceptance |
| `auth` | `auth.*` | active | CWE-204, CWE-307, CWE-384 | User enumeration, missing rate limit, session fixation |
| `business_logic` | `business_logic.*` | active | CWE-840 | Price/quantity tampering, negative/zero/huge values, currency swap, duplicate keys, race conditions |
| `headers` | `misconfig.headers` | safe | CWE-693 | Missing CSP, HSTS, X-Frame-Options, XCTO, Referrer-Policy, clickjacking |
| `cookies` | `misconfig.cookie` | safe | CWE-614, CWE-1004 | Missing Secure/HttpOnly/SameSite flags |
| `cors` | `misconfig.cors` | active | CWE-942 | Reflected origins and credentialed CORS misconfigurations |
| `exposed_files` | `exposure.*` | safe | CWE-538, CWE-527 | `.env`, `.git/HEAD`, backups, configs and sensitive paths |
| `graphql` | `api.graphql` | active | CWE-200 | Introspection enabled, field suggestion leaks |
| `openapi` | `api.openapi` | safe | CWE-200 | Exposed OpenAPI/Swagger specifications |
| `http_methods` | `misconfig.trace_enabled`, `misconfig.dangerous_methods` | active | CWE-693, CWE-650 | HTTP TRACE (XST) and advertised PUT/DELETE/PATCH/CONNECT |
| `path_traversal` | `injection.path_traversal` | active | CWE-22 | LFI / path traversal on file-like parameters (`/etc/passwd`, `win.ini`) |
| `crlf_injection` | `injection.crlf` | active | CWE-93 | Response header injection via CRLF in parameters |
| `host_header` | `misconfig.host_header_injection` | active | CWE-644 | `Host` / `X-Forwarded-Host` / `Forwarded` reflection (reset poisoning) |
| `csrf` | `csrf.missing_token` | safe | CWE-352 | POST forms without CSRF/XSRF/token fields |
| `backup_files` | `exposure.backup_file` | safe | CWE-530, CWE-538, CWE-527 | SQL dumps, `.bak`, `.zip`, `web.config`, `composer.json`, `package.json`, `.git/config`, `Dockerfile`, `.svn/entries` |
| `nosqli` | `injection.nosql` | active | CWE-943 | Error-based NoSQL injection (`$ne`, `$gt`, operator payloads) |
| `xxe` | `injection.xxe` | active | CWE-611 | XML external entity file disclosure and OOB canary on recipe endpoints |
| `ldap` | `injection.ldap` | active | CWE-90 | Error-based LDAP injection in query/form parameters |
| `hpp` | `injection.http_parameter_pollution` | active | CWE-235 | HTTP parameter pollution: duplicate parameters change the server-side value |
| `xslt` | `injection.xslt` | active | CWE-91 | XSLT stylesheet injection: arithmetic evaluation or processor error |
| `stack_traces` | `exposure.stack_trace` | active | CWE-209 | Verbose stack traces for Python, PHP, Ruby, ASP.NET, Classic ASP, Java, Node.js, Go and Perl |
| `deserialization` | `deserialization.untrusted` | safe | CWE-502 | PHP serialize(), Python pickle, Ruby Marshal/YAML, Java serialization, .NET BinaryFormatter and Node.js node-serialize markers in cookies/responses |
| `framework_debug` | `exposure.framework_debug` | safe | CWE-215 | Go pprof/expvar, Rails info routes/properties, Laravel Ignition health-check and Debugbar, Spring Boot Actuator index/mappings, Jolokia JMX |
| `source_disclosure` | `exposure.source_disclosure` | active | CWE-540 | Backup suffixes (`~`, `.bak`, `.old`, `.orig`, `.swp`, `.save`, `.phps`, `.txt`) and NTFS ADS (`::$DATA`) leaking PHP, Classic ASP, ASP.NET, Python, Ruby, JSP and Perl source |
| `viewstate` | `misconfig.viewstate_mac` | active | CWE-345 | ASP.NET `__VIEWSTATE` tampering accepted without a MAC validation error |
| `type_juggling` | `auth.type_juggling` | active | CWE-843 | PHP loose-comparison login bypass: magic hashes, booleans, `0`, array parameters |

## Payload library

The built-in payload sets are curated from [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT) and cover SQLi (error, time, auth bypass), XSS, SSTI (Python, PHP, Ruby, ASP.NET, Java, JS, Go, Perl), command injection, path traversal/LFI, LDAP, NoSQL, CRLF, open redirect, SSRF, JWT weak secrets, CORS origin probes, XSLT injection, PHP type juggling and PHP/Python/Ruby/Java/.NET/Node.js deserialization markers. `ombh payloads` lists categories and counts, `--search` queries payloads, and `--category` prints a set.

To extend probes with the full wordlists, clone the corpus next to the repo (or set `OMBH_PAYLOADS_DIR` / pass `--source`):

```bash
git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings.git ../PayloadsAllTheThings
python3 -m ombh payloads --category sqli.error --limit 20
```

## Security resource catalog

`ombh/resources.py` bundles the 79 security lists linked from [Hack-with-Github/Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) (MIT) and maps each one to the OmniBugHunter areas it supports (web, api, auth, injection, payloads, headers, business, wordlists, discovery, labs, ai, cloud, network, hardware, forensics, threat_intel, osint, red_team, crypto, reverse, exploit, static, learning, mobile). `ombh resources --guide` prints the area-to-check map; the full table is in [RESOURCES.md](RESOURCES.md).

## Mapping to common bug-class checklists

| Checklist category | Covered by |
|---|---|
| Injection (SQLi, NoSQLi, XSS, SSTI, CMDi, CRLF, XXE, LFI/path traversal, LDAP, HPP, XSLT) | `sqli`, `nosqli`, `xss`, `ssti`, `cmdi`, `crlf_injection`, `xxe`, `path_traversal`, `ldap`, `hpp`, `xslt` |
| Language-specific exposure (Python, PHP, Ruby, ASP.NET, Classic ASP, Java, Node.js, Go, Perl) | `stack_traces`, `deserialization`, `source_disclosure`, `viewstate`, `exposed_files` |
| Framework debug and profiling exposure (Go, Rails, Laravel, Spring, Jolokia) | `framework_debug`, `exposed_files` |
| Authentication logic flaws (type juggling, ViewState, JWT) | `type_juggling`, `viewstate`, `jwt`, `auth` |
| Authentication and session (enumeration, rate limit, session fixation, JWT) | `auth`, `jwt`, `cookies` |
| Access control (IDOR/BOLA, forced browsing, mass assignment) | `idor`, `exposed_files`, `business_logic` |
| Business logic (price, quantity, currency, pollution, race conditions) | `business_logic` |
| Client-side (XSS, CSRF, clickjacking, CORS) | `xss`, `csrf`, `headers`, `cors` |
| Configuration and exposure (headers, cookies, methods, host header, backups, API specs) | `headers`, `cookies`, `http_methods`, `host_header`, `backup_files`, `exposed_files`, `openapi`, `graphql` |
| SSRF and redirects | `ssrf`, `open_redirect` |

## Manual and recipe-driven flows

Bug classes that need credentials, multi-step business flows, mobile apps, cloud accounts or DNS control are handled through:

- `scope.json` authorization and target definitions,
- `recipe.json` login, object IDs, price/quantity endpoints and XML endpoints (`xxe.endpoints`),
- the AI agent playbooks in `ombh/prompts/playbooks/` for manual verification,
- `ombh lab` for safe local validation.

Checks are passive by default; active probes run only with `--active` and still respect the scope guard, exclusions, rate limit and request budget.
