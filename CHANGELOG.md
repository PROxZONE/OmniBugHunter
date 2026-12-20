# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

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
