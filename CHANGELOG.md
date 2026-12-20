# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-20

### Added

- Scope guard requiring explicit authorization and a non-empty authorization note.
- Deterministic scanner checks: SQLi, XSS, SSTI, command injection, SSRF canary, open redirect, IDOR, forced browsing, mass assignment, JWT, authentication and rate-limit checks, GraphQL/OpenAPI analysis, CORS, security headers, cookies and exposed files.
- Recipe-driven business-logic engine for price, quantity, currency, parameter-pollution and race-condition tampering.
- Provider-agnostic LLM layer (OpenAI, Anthropic, Gemini, OpenRouter, Groq, DeepSeek, Mistral, Together, xAI, Fireworks, Ollama, LiteLLM) with fallback chain, retries, cost tracking and traces.
- Autonomous agent loop with typed tool schemas and an approval gate.
- Structured AI triage, Markdown/JSON/SARIF/HackerOne reporting and a findings store with dedupe.
- Deliberately vulnerable local lab fixture bound to loopback only.
- Golden evaluation harness and 62-test offline unit suite.
- GitHub Actions CI workflow.
