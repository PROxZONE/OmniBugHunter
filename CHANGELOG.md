# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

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
