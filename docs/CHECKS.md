# Check coverage

Every check has a stable name, used with `--checks` and `--skip`. No check needs an AI model or an internet service.

## Built-in checks

**Risk** says when a check runs: `safe` always, `active` with `--active`, `intrusive` with `--active --intrusive`.
This table is written by `ombh checks --markdown`, and a test fails when it is out of date.

<!-- checks:start -->
67 checks in 11 topics.

### Injection

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `sqli` | active | CWE-89 | SQL injection: database errors, true/false conditions, conditional errors, UNION reads, time delays and out-of-band callbacks, in every request part |
| `nosqli` | active | CWE-943 | NoSQL injection: query errors, MongoDB operators such as $ne, and JavaScript conditions |
| `xss` | active | CWE-79 | Reflected cross-site scripting; the answer is parsed like a browser does, so escaped or quoted text is not reported |
| `stored_xss` | active | CWE-79 | Stored cross-site scripting: revisits pages and looks for test values that were sent earlier and now run as script |
| `ssti` | active | CWE-1336, CWE-134 | Server-side template injection: the server must solve several random multiplications in template syntax |
| `cmdi` | active | CWE-78 | OS command injection: shell arithmetic in the answer, time delays and out-of-band callbacks (Linux, macOS, Windows) |
| `code_injection` | active | CWE-95 | Input passed to eval/exec-style functions in Python, PHP, Ruby, JavaScript, Perl or expression languages |
| `path_traversal` | active | CWE-22 | Path traversal and local file inclusion: reads a harmless system file, or shows that the server tells existing from missing paths |
| `xxe` | active | CWE-611, CWE-776 | XML external entities: internal entity, local file, error message and callback, on XML bodies and XML-looking parameters |
| `xpath` | active | CWE-643 | XPath injection: parser errors and true/false conditions that only XPath understands |
| `xslt` | active | CWE-91 | XSLT injection: attacker-controlled stylesheet causes evaluation or parser errors |
| `ldap` | active | CWE-90 | LDAP injection: directory errors, and wildcards or brackets that act as filter syntax |
| `crlf_injection` | active | CWE-93 | CRLF injection into response headers |
| `ssi_esi` | active | CWE-97 | Server-side includes (Apache, IIS, nginx) and edge-side includes (Varnish, Akamai, Fastly) |
| `log4shell` | active | CWE-917 | Log4Shell (CVE-2021-44228): only confirmed by a DNS or HTTP callback to your own listener |
| `hpp` | active | CWE-235 | HTTP parameter pollution: duplicate parameter changes server-side value selection |
| `llm_injection` | active | CWE-1427 | AI chat features (recipe 'llm'): instructions hidden in the message change the answer, or the system text leaks |

### Requests and redirects

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `ssrf` | active | CWE-918 | Server-side request forgery confirmed by a callback listener, or by making the server fetch one of its own pages |
| `open_redirect` | active | CWE-601 | Open redirect through any parameter that ends up in a redirect, including common filter bypasses |
| `host_header` | active | CWE-644 | Host / X-Forwarded-Host reflection enabling password-reset poisoning |

### Access control

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `bola` | active | CWE-639 | Broken object-level authorization: one of your accounts reads objects that carry the other account's name |
| `bola_write` | intrusive | CWE-639 | One of your test accounts changes the other test account's object (changes data of your own two accounts only). Needs permission to change data |
| `idor` | active | CWE-639, CWE-862, CWE-915 | IDOR/BOLA and broken function-level authorization using two identities from the scope file |
| `hidden_fields` | intrusive | CWE-915 | Mass assignment found automatically: creates a test record with extra admin fields and looks for them in the site's answers. Needs permission to change data |
| `missing_auth` | safe | CWE-306 | Pages and API calls that need a login on paper but answer anonymous visitors with data |
| `forbidden_bypass` | active | CWE-863 | Ways around a 401/403 page: path tricks, URL-rewrite headers, trusted-proxy headers and other HTTP methods |
| `verb_tampering` | active | CWE-650 | Method override: a harmless request that the server treats as a forbidden method (X-HTTP-Method-Override, _method). Needs permission to change data |

### Login, sessions and tokens

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `auth` | active | CWE-204, CWE-307, CWE-384 | User enumeration, absent rate limiting on login, session fixation |
| `jwt` | active | CWE-347, CWE-521, CWE-613 | JWT: unsigned, unverified, expired and guessable tokens, algorithm confusion, and key ids that point to files or foreign servers |
| `type_juggling` | active | CWE-843 | PHP type juggling / loose comparison login bypass (magic hashes, booleans, zero, array parameters) |
| `reset_poisoning` | intrusive | CWE-640 | Password-reset poisoning (recipe 'password_reset'): the reset link is built from a request header. Sends one reset mail to your own test account. Needs permission to change data |
| `cookies` | safe | CWE-614, CWE-1004, CWE-1275 | Cookies without Secure, HttpOnly or SameSite, on every answer seen during the scan |
| `csrf` | safe | CWE-352 | State-changing forms without anti-CSRF tokens |
| `websocket_origin` | active | CWE-1385 | Cross-site WebSocket hijacking: the handshake is accepted from a foreign origin |

### Business logic

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `business_logic` | active | CWE-840 | Price/quantity/discount/currency tampering, parameter pollution and race conditions on recipe flows |

### APIs

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `openapi` | safe | CWE-200 | OpenAPI/Swagger spec discovers API endpoints with price/quantity/id parameters |
| `graphql` | safe | CWE-200 | GraphQL endpoint with introspection enabled |
| `graphql_settings` | active | CWE-200, CWE-352, CWE-598, CWE-770 | GraphQL: finds hidden endpoints and calls, field suggestions, unlimited batches, and queries over GET or plain forms (CSRF) |
| `jsonp` | active | CWE-346 | JSONP: other websites can read the answer through a script tag, or choose the code it runs |
| `cors` | safe | CWE-942 | CORS rules that let other websites read answers: reflected origins, look-alike names and the null origin |

### Uploads, caches and deserialization

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `file_upload` | intrusive | CWE-434 | File upload (recipe 'upload'): harmless test files with dangerous endings, checks whether they are stored and run. Needs permission to change data |
| `cache_poisoning` | active | CWE-444 | Web cache poisoning: request headers that change a stored page. Uses a private cache key, so real visitors never see the test |
| `cache_deception` | active | CWE-525 | Web cache deception: private pages that a cache stores because the address looks like a static file (needs an account in the scope file) |
| `deserialization` | safe | CWE-502 | Serialized objects exposed in cookies or responses (PHP, Python pickle, Ruby Marshal/YAML, Java, .NET, Node.js) |
| `unsafe_deserialization` | active | CWE-502 | Unsafe deserialization of request values: Python pickle and YAML (proved with a harmless pause), and parser errors of PHP, Java, Ruby and .NET |
| `viewstate` | active | CWE-345 | ASP.NET ViewState MAC validation disabled (tampered __VIEWSTATE accepted without a MAC error) |

### Browser side

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `dom_xss` | safe | CWE-79 | DOM XSS: follows values from the address bar, referrer or messages into dangerous JavaScript calls (code reading, no browser) |
| `vulnerable_js` | safe | CWE-1395 | Known vulnerable JavaScript libraries (retire.js data: jQuery, Angular, Bootstrap, lodash, DOMPurify and more) |
| `resource_integrity` | safe | CWE-319, CWE-353 | Scripts from other servers without a fingerprint (SRI), content loaded over plain HTTP, and scripts from hosts that no longer exist |
| `source_maps` | safe | CWE-540 | Source maps that give away the original front-end code, scanned for secrets as well |
| `headers` | safe | CWE-200, CWE-319, CWE-693, CWE-1021 | Missing or weak security headers on the entry page (CSP, HSTS, framing, MIME sniffing, banners) |

### Web servers, app servers and network

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `server_software` | safe | CWE-1104, CWE-1395 | Web server, app server and platform versions compared with known vulnerabilities, CISA's exploited list and end-of-support dates |
| `signatures` | safe | CWE-306, CWE-538 | 208 signatures: web server and app server consoles, open databases and DevOps services, leaked files, CMS and government systems |
| `services` | active | CWE-306, CWE-668 | Services on the ports listed in the scope file: web and app servers, databases, caches, remote administration (asks harmless questions only). Needs ports in the scope file |
| `tls` | safe | CWE-295, CWE-298, CWE-319, CWE-326, CWE-327 | TLS: certificate problems and expiry, old protocol versions (SSL 3.0, TLS 1.0, TLS 1.1), weak ciphers, and HTTP without redirect to HTTPS |
| `http_methods` | active | CWE-650, CWE-693 | TRACE and dangerous HTTP methods enabled on the target |
| `framework_debug` | safe | CWE-215 | Framework debug/profiling endpoints exposed (Go pprof, Rails info, Laravel Ignition/Debugbar, Spring Actuator, Jolokia) |
| `templates` | active | CWE-1395 | Your own or imported templates from ~/.ombh/templates (see 'ombh templates import') |

### DNS, mail and contact

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `domain` | safe | CWE-200, CWE-290, CWE-295, CWE-319, CWE-345 | Mail forgery protection (SPF, DMARC, MTA-STS), DNSSEC, CAA, and name servers that give away the whole zone |
| `takeover` | safe | CWE-350 | Dangling names: a DNS name of the target or of a server it links to that points at a cloud service nobody owns any more |
| `security_txt` | safe | CWE-1059 | security.txt (RFC 9116): whether people who find a bug can reach the security team, and whether the file has expired |

### Leaks

| Check | Risk | CWE | What it does |
|---|---|---|---|
| `exposed_files` | safe | CWE-527, CWE-538 | Sensitive files reachable without authentication (.git, .env, actuator, swagger), compared with the site's own 'not found' page |
| `backup_files` | safe | CWE-527, CWE-530, CWE-538 | Backup, dump, source and VCS files reachable over HTTP |
| `source_disclosure` | active | CWE-540 | Server-side script source disclosed through backup suffixes (~, .bak, .old, .swp, .phps, .txt) and NTFS ADS (::$DATA) |
| `stack_traces` | active | CWE-209 | Verbose framework stack traces disclosed (Python, PHP, Ruby, ASP.NET, Classic ASP, Java, Node.js, Go, Perl) |
| `secrets` | safe | CWE-798 | Keys, tokens and passwords left in scripts, pages and API answers (values are masked in the report) |
| `sensitive_data` | safe | CWE-359, CWE-522 | Passwords, identity numbers, cards and lists of personal data in answers for anonymous visitors (values are masked; disclosure programs stop here) |
<!-- checks:end -->

## How a finding is proved

A strange answer is not a finding. Each check looks for something that only happens when the flaw is real:

- **SQL, command, code and template injection:** the server solves a random calculation, answers a true and a false question differently, or waits exactly as long as asked. Each result is repeated with new random values.
- **SQL injection, every known angle:** a database error from the real parser, a true/false condition (boolean-blind), a conditional error, a `UNION SELECT` that returns a random marker the database had to produce (and often its version), a measured time delay, and an out-of-band callback for a blind database. The `UNION` marker is only accepted when it appears somewhere other than the payload echoed back, so a page that merely reflects input is not reported. Every payload reads or calculates; none writes, deletes or opens a shell.
- **XSS:** the answer is read the way a browser reads it. Escaped or quoted text is not reported.
- **Path traversal:** a harmless system file comes back, or existing and made-up paths give two clearly different answers. The scanner never creates files.
- **SSRF, XXE, Log4Shell and blind command injection:** the server calls back to a listener you run (`oob` in the scope file).
- **Access control:** your second test account sees the first account's data, and an anonymous visitor does not.
- **Files and consoles:** the answer is compared with the site's own "not found" page, so a site that says "OK" to everything stays quiet.

Each finding has a confidence: `confirmed` (proved as above), `likely` (strong sign, for example a version number) or `heuristic` (worth a look).

## Depth

| `--depth` | What changes |
|---|---|
| `quick` | Few requests. A first look, or a gentle check of a live system |
| `normal` | The default |
| `deep` | Also puts test values into common request headers and into parameter names, tries more payloads and reads more pages. Can take many times longer |

## Language and stack coverage

| Ecosystem | Probes and checks |
|---|---|
| Python | `stack_traces` (Traceback, Django/Jinja2/Werkzeug), `ssti.python`, `deserialization.python` (pickle), `source_disclosure`, `exposed_files` |
| PHP | `stack_traces`, `ssti.php`, `php.type_juggling`, `deserialization.php`, `source_disclosure`, `exposed_files`, `backup_files` |
| Ruby | `stack_traces`, `ssti.ruby`, `deserialization.ruby` (Marshal/YAML), `framework_debug` (Rails), `source_disclosure` |
| ASP.NET / Classic ASP | `stack_traces`, `viewstate` (MAC validation), `ssti.asp`, `deserialization.dotnet`, `source_disclosure` (`.aspx`, `.asp`, `::$DATA`), `exposed_files` (`web.config`, `Trace.axd`, `elmah.axd`, `global.asax`) |
| Java | `stack_traces`, `ssti.java`, `deserialization.java` (`AC ED 00 05`), `framework_debug` (Spring Actuator, Jolokia), `source_disclosure` (JSP) |
| Node.js / JavaScript | `stack_traces`, `ssti.js`, `deserialization.node` (node-serialize), `framework_debug` |
| Go | `stack_traces` (panic/goroutine), `ssti.go` (text/template), `framework_debug` (pprof/expvar) |
| Perl | `stack_traces` (`@INC`, `at ... line N`), `ssti.perl` (Template Toolkit/Mason), `source_disclosure` |
| XSLT | `xslt` injection check and payload set |

## Payload library

The built-in payload sets are curated from [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT) and cover SQLi (error, time, auth bypass), XSS, SSTI (Python, PHP, Ruby, ASP.NET, Java, JS, Go, Perl), command injection, path traversal/LFI, LDAP, NoSQL, CRLF, open redirect, SSRF, JWT weak secrets, CORS origin probes, XSLT injection, PHP type juggling and PHP/Python/Ruby/Java/.NET/Node.js deserialization markers. `ombh payloads` lists categories and counts, `--search` queries payloads, and `--category` prints a set.

To extend probes with the full wordlists, clone the corpus next to the repo (or set `OMBH_PAYLOADS_DIR` / pass `--source`):

```bash
git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings.git ../PayloadsAllTheThings
python3 -m ombh payloads --category sqli.error --limit 20
```

### Names of the payload sets

Bundled payload sets are curated from [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT): `sqli.error`, `sqli.time`, `sqli.auth_bypass`, `xss`, `ssti`, `cmdi`, `path_traversal`, `ldap`, `nosql`, `crlf`, `open_redirect`, `ssrf`, `jwt.weak_secrets` and `cors.origins`, plus language-specific sets `ssti.python`, `ssti.php`, `ssti.ruby`, `ssti.asp`, `ssti.java`, `ssti.js`, `ssti.go`, `ssti.perl`, `xslt`, `php.type_juggling`, `deserialization.php`, `deserialization.python`, `deserialization.ruby`, `deserialization.java`, `deserialization.dotnet` and `deserialization.node`. If a local clone exists (sibling folder, `OMBH_PAYLOADS_DIR`, or `--source`), its Intruder wordlists are merged into the library automatically.

```bash
git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings.git ../PayloadsAllTheThings
python3 -m ombh payloads                       # categories, bundled/external counts
python3 -m ombh payloads --category ldap       # print payloads
python3 -m ombh payloads --search sleep        # substring search
```

## Security resource catalog

`ombh/resources.py` bundles the 79 security lists linked from [Hack-with-Github/Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) (MIT) and maps each one to the OmniBugHunter areas it supports (web, api, auth, injection, payloads, headers, business, wordlists, discovery, labs, ai, cloud, network, hardware, forensics, threat_intel, osint, red_team, crypto, reverse, exploit, static, learning, mobile). `ombh resources --guide` prints the area-to-check map; the full table is in [RESOURCES.md](RESOURCES.md).

Every "awesome list" linked from [Hack-with-Github/Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) (79 lists across 18 categories) is bundled as reference data in `ombh/resources.py` and mapped to the OmniBugHunter check areas it supports — web, api, auth, injection, business, wordlists, discovery, labs, AI and more. The full catalog is in [RESOURCES.md](RESOURCES.md).

```bash
python3 -m ombh resources                       # all 79 lists
python3 -m ombh resources --guide               # how each area maps to checks
python3 -m ombh resources --area auth           # lists that feed auth checks
python3 -m ombh resources --search "payloads"   # keyword search
```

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
