# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Bug catalogue:** `ombh bugs` lists 104 named bugs (Heartbleed, Shellshock, Log4Shell, XZ backdoor and others) and 90 classes of mistakes with what finds them, how sure the result is, and what to do when it cannot be tested. `coverage --compare` looks up every row of your own bug list, `matrix` writes a test plan. New page `docs/BUGS.md`.
- **Published advisories on your computer:** `ombh intel update --advisories` stores more than 295,000 records for nine package systems, `--system` those of Debian, Ubuntu or Alpine, and `--nvd` products of the National Vulnerability Database by lowest score (61,792 entries from 9.0 up). 4,389 critical ones are bundled and work offline. Versions are compared by the rules of each package system.
- **Source code scanner:** `ombh code` follows values from outside into dangerous calls in Python, JavaScript/TypeScript, PHP, Java/Kotlin, Go, Ruby and C#, also across files. It finds memory mistakes in C and C++, secrets, weak cryptography, races, slow regular expressions, vulnerable and malicious packages, and unsafe pipelines, containers and cloud files. New page `docs/CODE.md`.
- **Front end and back end in one scan:** `ombh scan --code FOLDER` tests the addresses found in the source on the running site and puts both kinds of findings into one report.
- **`ombh host`:** read-only check of the computer it runs on: missing security updates, processor flaws, container escape conditions, settings and files.
- **21 new checks, now 88:** `tls_attacks`, `shellshock`, `struts_ognl`, `spring4shell`, `text4shell`, `smuggling`, `second_order_sqli`, `oauth`, `saml`, `mfa`, `predictable_session`, `padding_oracle`, `workflow`, `prototype_pollution`, `server_prototype_pollution`, `post_message`, `dom_clobbering`, `rag_injection`, `llm_output`, `dns_rebinding`, `request_filter`.
- **New look of the README and the docs:** new banner, an animated scan, charts, pictures of the reports and of every main command in light and dark, and more badges.
- **Colors in the terminal** for severity and certainty. Files and pipes get plain text, and `NO_COLOR` is respected.
- **Third practice site** with the named bugs: `ombh lab --site arena`, with `--safe` for a fixed twin.
- **Recipe file:** `oauth`, `saml`, `mfa`, `workflow`, `rag`, `internal`, `code_seeds`, `code_endpoints`, and `page` in `llm`.
- **Branding on every report:** HTML, Markdown, JSON, SARIF, HackerOne, disclosure and load reports, and the saved findings file, now say "Tested with OmniBugHunter by PROxZONE". The HTML report has a logo at the top. The text lives in one file, `ombh/branding.py`.
- **Stronger SQL injection:** on top of database errors, boolean-blind and time-based tests, the `sqli` check now does **UNION-based** detection (finds the column count, returns a random marker the database had to produce, and often reads the database version) and **out-of-band** detection for a blind database (Microsoft SQL Server, Oracle, MySQL/MariaDB make a lookup to your own listener). The UNION marker is only accepted when it appears somewhere other than the payload echoed back, so a page that merely reflects input is not reported.
- **Capacity / load testing** with `ombh load`: raises traffic in stages and stops the moment the target shows strain (errors climb, it returns 429/503, or latency spikes). It reports throughput and response-time percentiles per stage. It needs the `load` capability, so a public disclosure program (VDP) can never run it; it is for systems you own or are contracted to test. Concurrency, stage length and total time are capped in code. This is **not** a denial-of-service tool and has no flood mode. See [docs/LOAD.md](docs/LOAD.md).
- **34 new checks, now 67.** Access control (`bola`, `bola_write`, `hidden_fields`, `missing_auth`, `forbidden_bypass`, `verb_tampering`), injection (`code_injection`, `xpath`, `stored_xss`, `dom_xss`, `ssi_esi`, `log4shell`, `unsafe_deserialization`, `llm_injection`), servers and network (`server_software`, `signatures`, `services`, `tls`, `domain`, `takeover`, `security_txt`, `templates`), browser side (`vulnerable_js`, `resource_integrity`, `source_maps`, `jsonp`, `websocket_origin`), caches and recovery (`cache_poisoning`, `cache_deception`, `reset_poisoning`, `file_upload`), and `graphql_settings`, `secrets`, `sensitive_data`.
- **Web server and app server testing:** 49 products with version rules and end-of-support dates, 208 signatures for consoles, open services and leaked files, and service checks on the ports listed in the scope file.
- **Government mode:** scans of public bodies need a named permission, run with gentle limits under a public policy, and stop at personal data. `ombh programs` lists 39 official programs and writes scope files for them or for your own systems.
- **Scan history** in SQLite with `ombh history` and `ombh diff --fail-on-new`.
- **Reports:** one-file HTML report, disclosure report (`--format vdp`), and `ombh compliance` for OWASP Top 10:2025 and NIST SP 800-53.
- **Vulnerability data:** CISA Known Exploited Vulnerabilities and retire.js, refreshed with `ombh intel update`. Import of simple nuclei templates with `ombh templates import`.
- **Scope file:** `ports`, `program`, `window`, `contact`, `headers`, `oob`, `workers`, `proxy`, `verify_tls`. Scan options `--depth`, `--intrusive`, `--skip`, `--html`, `--no-history`.
- **Recipe file:** `seeds`, `endpoints`, `upload`, `password_reset`, `llm`, `websocket`, `targets`.
- **Second practice site**, a public-service portal: `ombh lab --site agency`, with `--safe` for a fixed twin.
- **Outside benchmarks** in `evals/external/`: OWASP Benchmark for Python, DSVW and VAmPI.
- Agent playbooks `api`, `servers` and `government`, `ombh checks`, and documentation pages for every topic.

### Changed

- Injection checks need proof (a solved random calculation, a repeated true/false difference, a measured delay or a callback) and test JSON values, path segments, cookies and headers as well.
- Missing files are recognised by the site's own "not found" page, so sites that answer 200 to everything no longer cause false alarms.
- The AI agent can only run checks that the permission in the scope file covers.
- The default Claude model is `claude-sonnet-5-6`, because the former default was retired.
- A recipe file that cannot be read now stops the scan. Before, the scan went on without it.
- The comparison with Claude-BugHunter in the README contained mistakes and was corrected.

### Added earlier in this version

- Defensive skills framework: 200 structured playbooks across 20 domains (`ombh/playbooks/<Domain>/*.md`) with YAML front matter, fixed guidance sections and a manifest with SHA-256 hashes.
- Zero-dependency `ombh/skills/` package: strict front-matter schema parser, corpus loader with `--skills-dir`/`OMBH_SKILLS_DIR`/XDG config resolution, offline IDF-weighted auto-router, validation gate (structure, schema, duplicates, manifest integrity, offensive-content scan, zero-dependency import/pyproject check), atomic store with timestamped backups/rollback and near-duplicate clustering, authoring workspace initializer and multi-harness exporter (Claude Code, Codex, OpenCode, Hermes, AntiGravity).
- CLI: `ombh doctor`, `ombh skills list|show|route|validate|export|rollback|duplicates|init` with `--json`, `--dry-run` and `--check`, and `ombh init` engagement scaffolding.
- Read-only MCP server (`ombh mcp`) exposing allowlisted tools: `scope_check`, `list_findings`, `summarize_report`, `triage_status`, `run_eval`, `list_skills`, `show_skill`, `route_skills`, `validate_skills` and `export_preview`.
- Payload library (`ombh/payloads.py`) curated from [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT) across 14 categories, with optional merge of a local PayloadsAllTheThings clone (`OMBH_PAYLOADS_DIR`, sibling checkout or `--source`).
- `ombh payloads` CLI command to list categories, print a payload set, search payloads and emit JSON.
- New checks: `ldap` (error-based LDAP injection, CWE-90) and `hpp` (HTTP parameter pollution, CWE-235), plus lab routes and golden eval cases for both.
- Repository-wide payload upgrades: SQLi error/auth-bypass, SSTI, CMDi, path traversal, NoSQL, CRLF, JWT weak secrets and CORS origin probes now draw from the payload library.
- Language-specific payload categories: `ssti.python`, `ssti.php`, `ssti.ruby`, `ssti.asp`, `ssti.java`, `ssti.js`, `xslt`, `php.type_juggling`, `deserialization.php`, `deserialization.python`, `deserialization.ruby`.
- New checks: `stack_traces` (verbose errors for Python, PHP, Ruby, ASP.NET, Classic ASP, Java, Node.js), `xslt` (XSLT injection) and `deserialization` (serialized objects in cookies/responses), with lab routes, unit tests and golden eval cases.
- Exposed-file checks for language artifacts (`web.config`, `Trace.axd`, `elmah.axd`, `global.asax`, Classic ASP backups, `composer.json`, `Gemfile`, `requirements.txt`) and `X-Powered-By`/`X-AspNet-Version`/`X-AspNetMvc-Version`/`X-Runtime` tech banner detection.
- New checks in `ombh/scanner/frameworks.py`: `framework_debug` (Go pprof/expvar, Rails info, Laravel Ignition/Debugbar, Spring Actuator, Jolokia), `source_disclosure` (backup suffixes and NTFS ADS leaking PHP, Classic ASP, ASP.NET, Python, Ruby, JSP and Perl source), `viewstate` (ASP.NET ViewState MAC validation) and `type_juggling` (PHP loose-comparison login bypass via magic hashes, booleans, `0` and array parameters).
- Security resource catalog (`ombh/resources.py`) of all 79 lists from [Hack-with-Github/Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) mapped to OmniBugHunter check areas, with the `ombh resources` CLI command (`--guide`, `--area`, `--category`, `--search`, `--json`) and `docs/RESOURCES.md`.
- New OmniLab fixture routes (`/debug/pprof/`, `/rails/info/routes`, `/legacy/checkout.php~`, `/legacy/orders.asp::$DATA`, `/legacy/cart.aspx`, hardened `/legacy/secure.aspx`, `/api/php-login`), 6 golden eval cases (now 40) and a ViewState MAC negative control, plus `assets/ombh-frameworks.jpg`.
- Agent tooling: `list_checks`, `run_checks` (per-check error isolation), `search_payloads`, `list_findings`, strict tool-argument validation with actionable errors, a repeated-failing-call guard, trace recording for unexpected router errors, and conversation compaction for long runs.
- Language coverage: Go and Perl stack-trace patterns, Java/.NET/Node.js deserialization markers, and payload sets `ssti.go`, `ssti.perl`, `deserialization.java`, `deserialization.dotnet`, `deserialization.node` (30 sets total).
- README badges, language/stack coverage matrix and GitHub repository topics.

### Fixed

- A scan no longer takes over the findings that an older `findings.json` in the same folder has. Bugs that were already fixed, or that belong to another site, showed up as open. Use `--append` to collect several scans in one file.
- Long lines in the terminal end after a whole word, and counts read "1 file" instead of "1 files".
- The README said that every finding has a CVSS score. Many have one, but not all.
- UNION-based SQL injection is reported only when a misspelled `SELECT` makes the marker disappear. Before, a page that removed the quotes and repeated the rest was reported as proven. The OWASP Benchmark had 9 such false alarms outside its SQL category. The block page of a firewall no longer counts as an accepted query either.
- Script text inside a redirect answer is no longer reported as XSS, because browsers never show that page.
- A page that only refuses line breaks is not mistaken for unsafe deserialization.
- A passive-only permission is now enforced for `--active` and for every check the AI agent starts.
- Triage asks for enough output tokens, so answers of models that think first are not cut off.
- Reduced false positives: SQL error fallback requires a literal "syntax error"; reflected payload text no longer matches NoSQL error signatures.

## [1.0.0] - 2026-12-20

### Added

- Scope guard requiring explicit authorization and a non-empty authorization note.
- 24 deterministic scanner checks: SQLi, NoSQLi, XSS, SSTI, command injection, SSRF canary, open redirect, IDOR, forced browsing, mass assignment, JWT, authentication and rate-limit checks, GraphQL/OpenAPI analysis, CORS, security headers, cookies, exposed files, HTTP methods, path traversal, CRLF injection, host header injection, CSRF, backup files and XXE.
- README banner image (`assets/ombh-banner.jpg`) and check coverage matrix (`docs/CHECKS.md`).
- Cross-shell launchers and installers: `scripts/ombh.sh`, `scripts/ombh.ps1`, `scripts/ombh.cmd`, `scripts/install.sh`, `scripts/install.ps1`.
- Recipe-driven business-logic engine for price, quantity, currency, parameter-pollution and race-condition tampering.
- Provider-agnostic LLM layer (OpenAI, Anthropic, Gemini, OpenRouter, Groq, DeepSeek, Mistral, Together, xAI, Fireworks, Ollama, LiteLLM) with fallback chain, retries, cost tracking and traces.
- Autonomous agent loop with typed tool schemas and an approval gate.
- Structured AI triage, Markdown/JSON/SARIF/HackerOne reporting and a findings store with dedupe.
- Deliberately vulnerable local lab fixture bound to loopback only.
- Golden evaluation harness and 62-test offline unit suite.
- GitHub Actions CI workflow.
