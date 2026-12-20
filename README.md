# OmniBugHunter

[![CI](https://github.com/PROxZONE/OmniBugHunter/actions/workflows/ci.yml/badge.svg)](https://github.com/PROxZONE/OmniBugHunter/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-160%20passing-brightgreen.svg)](#tests)
[![Checks](https://img.shields.io/badge/deterministic%20checks-33-blueviolet.svg)](docs/CHECKS.md)
[![Payloads](https://img.shields.io/badge/payload%20sets-30-ff69b4.svg)](#payload-library-payloadsallthethings)
[![Providers](https://img.shields.io/badge/LLM%20providers-12-orange.svg)](#providers)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Security policy](https://img.shields.io/badge/security-policy-blue.svg)](SECURITY.md)

![OmniBugHunter banner](assets/ombh-banner.jpg)

![OmniBugHunter language and framework coverage](assets/ombh-frameworks.jpg)

**A model-agnostic autonomous bug-hunting engine for authorized security testing.** Works with any LLM (OpenAI, Anthropic Claude, Google Gemini, OpenRouter, Groq, DeepSeek, Mistral, Together, xAI, Fireworks, local Ollama, or anything through LiteLLM), ships a real deterministic scanner with 33 checks, a scope-guarded HTTP engine, an AI tool-calling agent, structured AI triage, reports in Markdown / JSON / SARIF / HackerOne format, a golden eval set, and a curated security resource catalog from Awesome-Hacking.

It is the next step up from prompt-only bundles like `Claude-BugHunter`: instead of instructions a model may ignore, the rules (scope, rate limits, request budget, tool approval, cost caps) are enforced in code, and every model call is traced with tokens, latency and cost.

> **Authorized testing only.** Only run OmniBugHunter against systems you own or that explicitly authorize testing in their bug-bounty / engagement scope. The engine refuses to start without `"authorized": true` and an `authorization_note` in the scope file, blocks every URL outside the listed targets, blocks local/private hosts unless you opt in, never targets cloud metadata endpoints, and defaults to passive checks until you pass `--active`.

---

## What is inside

| Area | Capability |
|---|---|
| **HTTP engine** | Scope guard (allowlist, exclusions, wildcard subdomains, SSRF/metadata block), token-bucket rate limit, request budget, timeouts, no auto-redirect across scope, evidence capture with header redaction |
| **Checks (deterministic)** | `sqli` (error + time), `xss` (reflected), `ssti`, `cmdi` (time-based), `ssrf` (in-process canary), `open_redirect`, `idor` (two-identity BOLA), mass assignment, forced browsing, `jwt` (alg=none, weak HS256 secret, expired accepted), user enumeration, session fixation, missing rate limit, `business_logic` (price tampering, quantity tampering, unbounded quantity, currency swap, duplicate-key pollution, race conditions), `headers`, `cookies`, `cors`, `exposed_files`, `graphql`, `openapi`, `http_methods` (TRACE, dangerous verbs), `path_traversal` (LFI), `crlf_injection`, `host_header` (password-reset poisoning), `csrf`, `backup_files` (SQL dumps, backups, VCS metadata), `nosqli` (error-based), `xxe` (file + OOB canary), `framework_debug` (Go pprof/expvar, Rails info, Laravel Ignition/Debugbar, Spring Actuator, Jolokia), `source_disclosure` (PHP/ASP/ASP.NET/Python/Ruby/JSP/Perl backup suffixes and NTFS ADS), `viewstate` (ASP.NET ViewState MAC validation), `type_juggling` (PHP loose-comparison login bypass) — see [docs/CHECKS.md](docs/CHECKS.md) for the full checklist mapping |
| **Business logic** | Recipe-driven multi-step flows: price = 0 / negative / 0.01 / tiny / -100000, quantity = 0 / -1 / -100 / 1e9 / 0.5, currency swap, duplicate JSON keys, concurrent race tests (gift cards, coupons, redemptions) with a safe-flow control that must stay silent |
| **AI layer** | Provider router with fallback chains, retries with backoff on 429/5xx, per-request max tokens, per-run cost cap, JSON-schema tool calling with argument validation, self-repair on tool errors (bounded repeated-call guard, per-check error isolation, context compaction), approval gate for active tools, full JSONL traces (prompts, tool calls, outputs, usage, cost) |
| **AI triage** | Strict structured output (`is_true_positive`, `confidence`, `severity`, `reason`, `reproduction_steps`, `remediation`), schema validation + one repair retry |
| **Reporting** | Markdown report, JSON, SARIF 2.1.0, HackerOne-style submission, CVSS 3.1 scoring, CWE mapping, evidence redaction |
| **Evals** | Golden set (40 cases + 3 negative controls) run against a bundled deliberately-vulnerable local fixture; precision / recall / F1, per-check latency, optional LLM triage metrics |
| **Resources** | Curated catalog of 79 security lists from [Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) mapped to OmniBugHunter check areas (`ombh resources`, [docs/RESOURCES.md](docs/RESOURCES.md)) |
| **Prompts** | Versioned prompt files (`ombh/prompts/planner.md`, `ombh/prompts/triage.md`) and model-agnostic playbooks (`ombh/prompts/playbooks/*.md`) |
| **Defensive skills** | 200 structured defensive playbooks across 20 domains (`ombh/playbooks/<Domain>/*.md`) with YAML front matter, strict schema validation, offline auto-routing, duplicate clustering, a validation gate (schema, manifest, duplicates, offensive-content scan, zero-dependency import check), atomic writes with timestamped backups/rollback, and a multi-harness exporter for Claude Code, Codex, OpenCode, Hermes and AntiGravity |

### Language and stack coverage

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

### Compared with Claude-BugHunter

| | Claude-BugHunter | OmniBugHunter |
|---|---|---|
| Works with | Claude Code only | Any LLM provider, with automatic fallback |
| Scanning | Instructions/prompt skills | Working Python engine + 33 deterministic checks + language/framework-aware probes (Python, ASP.NET, XSLT, Classic ASP, PHP, Ruby, Java, Node.js, Go, Perl, Rails, Laravel, Spring) + business-logic flows + 30 payload sets curated from PayloadsAllTheThings + Awesome-Hacking resource catalog |
| Business logic | Methodology text | Executable price/quantity/currency/pollution/race tests with baseline comparison |
| Safety controls | Guidance only | Enforced in code: authorization gate, URL allowlist, rate limit, request budget, tool approval, cost cap |
| Evidence | Manual | Captured requests/responses, redacted, attached to findings |
| Quality measurement | None | Golden eval set with precision/recall/F1 and negative controls |
| Output | Notes | Findings JSON, Markdown, SARIF 2.1.0, HackerOne submission |

---

## Quickstart

Requirements: Python 3.10+ (no third-party packages for the core; `litellm` optional).

```bash
git clone https://github.com/PROxZONE/OmniBugHunter.git
cd OmniBugHunter

# 1. Run the eval against the bundled local lab (no API keys needed)
python3 evals/run_eval.py

# 2. List LLM providers and which keys are configured
python3 -m ombh providers

# 3. Optional: install the console script
pip install -e .    # or: pip install -e '.[llm]' for litellm

# 4. Try the full pipeline against the local lab
python3 -m ombh lab --port 8765 &
cp scope.example.json scope.json          # edit: targets, authorization_note
python3 -m ombh scan --scope scope.json --recipe recipe.example.json --active \
  --out findings.json --report report.md --sarif report.sarif
python3 -m ombh report --findings findings.json --format md --out report.md

# 5. Autonomous LLM hunting + AI triage (needs a provider key)
export OPENAI_API_KEY=...          # or ANTHROPIC_API_KEY / GEMINI_API_KEY / ...
python3 -m ombh hunt --scope scope.json --recipe recipe.example.json --active \
  --model openai:gpt-4o-mini,anthropic:claude-sonnet-4-5 \
  --max-steps 10 --max-cost 1.0 --out findings.json --report report.md
```

`--yes-active` auto-approves active agent tools; without it the agent asks before every mutating request or check (and denies them in non-interactive shells).

### Cross-shell launchers

Run OmniBugHunter from any shell without activating a virtualenv (the launchers pick `.venv` if present, otherwise system Python):

| Shell | Run | Install / setup |
|---|---|---|
| POSIX sh / bash / zsh | `scripts/ombh.sh --help` | `scripts/install.sh` |
| PowerShell (Windows, macOS, Linux) | `./scripts/ombh.ps1 --help` | `./scripts/install.ps1` |
| Windows cmd | `scripts\ombh.cmd --help` | `scripts\install.ps1` |
| Any Python shell / REPL | `python -m ombh --help` | `pip install -e ".[dev]"` |

All launchers forward arguments unchanged to `python -m ombh` and work from any working directory.

---

## Providers

Set any provider key in the environment (or Vault) and it is picked up automatically, or name a chain explicitly with `--model`:

```bash
--model anthropic:claude-sonnet-4-5,openai:gpt-4o-mini
--model openai:gpt-4o-mini --max-cost 0.5 --max-tokens 2048
--model ollama:llama3.1                                  # local, no key
--model litellm:openrouter/anthropic/claude-3.5-sonnet   # anything LiteLLM supports
```

| Provider | Env key | Default model | Protocol |
|---|---|---|---|
| `openai` | `OPENAI_API_KEY` (+ `OPENAI_BASE_URL` for compatible gateways) | `gpt-4o-mini` | Chat Completions |
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-4-5` | Messages API |
| `gemini` | `GEMINI_API_KEY` / `GOOGLE_API_KEY` | `gemini-2.0-flash` | generateContent |
| `openrouter` | `OPENROUTER_API_KEY` | `openrouter/auto` | OpenAI-compatible |
| `groq` | `GROQ_API_KEY` | `llama-3.3-70b-versatile` | OpenAI-compatible |
| `deepseek` | `DEEPSEEK_API_KEY` | `deepseek-chat` | OpenAI-compatible |
| `mistral` | `MISTRAL_API_KEY` | `mistral-large-latest` | OpenAI-compatible |
| `together` | `TOGETHER_API_KEY` | `meta-llama/Llama-3.3-70B-Instruct-Turbo` | OpenAI-compatible |
| `xai` | `XAI_API_KEY` | `grok-3-mini` | OpenAI-compatible |
| `fireworks` | `FIREWORKS_API_KEY` | `accounts/fireworks/models/llama-v3p3-70b-instruct` | OpenAI-compatible |
| `ollama` | — (`OLLAMA_BASE_URL`) | `llama3.1` | OpenAI-compatible |
| `litellm` | per underlying provider | `<provider>/<model>` | LiteLLM |

**Fallback:** models are tried in order. HTTP 429/5xx/timeouts are retried with exponential backoff (respecting `Retry-After`, capped at 8s); auth/400 errors move to the next provider immediately. Every attempt is written to the trace file (`--trace-dir traces/`). The cost cap is checked before every call. Prices are approximate list prices in `PRICING`; unknown models are marked `cost_known=false` and counted as $0.

---

## Scope file (`scope.json`)

```json
{
  "engagement": "example-bounty",
  "authorized": true,
  "authorization_note": "HackerOne program #123 scope, or the app I own",
  "targets": ["https://app.example.com"],
  "exclude": ["/api/account/delete"],
  "max_rps": 5,
  "max_requests": 1500,
  "timeout": 8,
  "allow_local": false,
  "identities": {
    "alice": { "headers": { "Cookie": "session=..." } },
    "bob":   { "headers": { "Cookie": "session=..." } }
  },
  "tokens": []
}
```

- `authorized` must be `true` and `authorization_note` non-empty, otherwise the engine refuses to run.
- `targets` supports exact origins, ports, base paths (`https://example.com/staging`) and wildcard subdomains (`https://*.example.com`, apex excluded).
- Every request (including redirects, SSRF canary probes and `http_probe` tool calls) passes `ScopeGuard.check`.
- `exclude` entries starting with `/` are path prefixes; others are substrings.
- `allow_local` is needed for `127.0.0.1` / private ranges (used by the lab and eval). Cloud metadata hosts are always blocked.
- `identities` are the two accounts used by IDOR / mass-assignment / race tests. Use disposable test accounts in the program's scope.

Check a URL without sending anything:

```bash
python3 -m ombh scope-check --scope scope.json --url https://app.example.com/api/cart
```

---

## Recipe file (`recipe.json`)

The recipe tells the engine which flows to exercise. See `recipe.example.json` and `evals/recipe.json`.

```json
{
  "business": {
    "flows": [{
      "name": "checkout-flow",
      "identity": "alice",
      "steps": [
        { "method": "POST", "url": "/api/cart", "json": { "product_id": 1, "quantity": 1, "price": 49.99 } },
        { "method": "POST", "url": "/api/checkout", "json": {} }
      ],
      "price_fields": ["price"],
      "quantity_fields": ["quantity"],
      "total_field": "total"
    }]
  },
  "idor": [{ "method": "GET", "url": "/api/orders/1001", "owner": "alice", "attacker": "bob" }],
  "authz": [{ "method": "GET", "url": "/api/admin", "identity": "bob", "label": "admin panel" }],
  "mass_assignment": [{ "method": "PATCH", "url": "/api/profile", "identity": "alice", "json": { "name": "Alice" } }],
  "login": {
    "url": "/api/login",
    "json": { "username": "alice", "password": "password123" },
    "valid_username": "alice", "invalid_username": "no-such-user", "wrong_password": "wrong-password"
  },
  "session": {
    "login": { "url": "/api/login", "json": { "username": "alice", "password": "password123" } },
    "protected": { "url": "/api/profile", "identity": "alice" }
  },
  "race": [{ "name": "redeem", "url": "/api/redeem", "identity": "alice", "json": { "code": "GIFT-100" }, "concurrency": 8, "max_success": 1, "success_field": "credited" }],
  "rate_limit": [{ "method": "GET", "url": "/api/products/1", "requests": 15 }],
  "graphql": ["/api/graphql"],
  "jwt": { "protected_url": "/api/jwt/me", "tokens": ["<jwt>"] }
}
```

How a business-logic flow is judged: the baseline flow must be accepted and produce a `total_field` (e.g. `49.99`). Each variant re-runs the same steps with one field changed; a finding is raised only when the server accepts the tampered flow **and** the resulting total drops by ≥10%, is ≤ 0, or an unbounded quantity scales the total by ≥1000×. A server that ignores client prices (like the lab's `/api/quote`) produces no finding.

---

## CLI

```
ombh providers                      list providers and key availability
ombh scope-check --scope S --url U  verify a URL is in scope
ombh scan    --scope S [--recipe R] [--active] [--checks a,b] --out findings.json [--report r.md] [--sarif r.sarif] [--trace-dir traces]
ombh hunt    --scope S [--recipe R] [--active] --model provider:model,... [--max-steps 10] [--max-cost 1.0] [--yes-active]
ombh triage  --findings findings.json --model ...
ombh report  --findings findings.json --format md|json|sarif|h1 --out file
ombh eval    [--llm provider:model] [--out eval.json]
ombh payloads [--category C] [--search Q] [--source PATH] [--json]
ombh resources [--guide] [--area A] [--category C] [--search Q] [--json]
ombh lab     [--port 8765]
ombh init    --dir ./engagement
ombh doctor  [--skills-dir S] [--dir D] [--json]
ombh mcp     [--scope S] [--findings F] [--log L] [--skills-dir S]
ombh skills  list|show|route|validate|export|rollback|duplicates|init ...
```

Run without installing: `python3 -m ombh <command>`.

### Defensive skills framework (200 skills, 20 domains)

`ombh/playbooks/` ships 200 defensive playbooks (10 each in Auth, Authorization, Cryptography, InputValidation, SessionManagement, ApiSecurity, DataProtection, LoggingMonitoring, Configuration, DependencySupplyChain, SecretsManagement, FileHandling, BusinessLogic, CloudSecurity, ContainerSecurity, ClientSide, NetworkTransport, SecureDevelopment, PrivacyCompliance and AiSecurity). Every skill has YAML front matter (`id`, `name`, `domain`, `version`, `severity`, `description`, `cwe`, `owasp`, `tags`, `triggers`, `safe_testing`, `references`) and fixed sections (Overview, When to Use, Detection Checklist, Safe Verification, Evidence and Redaction, Severity Rubric, Remediation, CWE and OWASP Mapping, Related Skills). The corpus is defensive-only: the validation gate rejects offensive payload markers, exploit templates and evasion tables.

```bash
python3 -m ombh doctor                                   # environment health (10 checks)
python3 -m ombh skills list --domain Auth --json         # browse the corpus
python3 -m ombh skills show auth-jwt-validation          # one skill, full guidance
python3 -m ombh skills route "JWT algorithm confusion"   # offline keyword/IDF router, no LLM needed
python3 -m ombh skills validate --strict                 # schema, manifest, duplicates, safety, zero-dependency gate
python3 -m ombh skills duplicates --threshold 0.82       # near-duplicate clusters (identical content is an error)
python3 -m ombh skills export --harness all --out ./project --dry-run
python3 -m ombh skills export --harness claude --out ./project
python3 -m ombh skills rollback --out ./project --list   # then --backup <id> to restore
python3 -m ombh skills init --dir ./my-skills [--empty]  # authoring workspace; refuses overwrite without --force
```

Export targets: Claude Code `.claude/skills/<id>/SKILL.md`, Codex and AntiGravity `.agents/skills/<id>/SKILL.md`, OpenCode `.opencode/skills/<id>/SKILL.md`, Hermes `.hermes/skills/<domain>/<id>/SKILL.md`. Exported front matter uses the portable Agent Skills fields (`name`, `description`, `license`, string-valued `metadata`). Exports are atomic, create a timestamped backup under `<out>/.ombh-backups/` before overwriting (keep the last 10; `--no-backup` skips it), and `--check` exits 1 when files differ from what would be exported. `--skills-dir` (or `OMBH_SKILLS_DIR`, then `$XDG_CONFIG_HOME/ombh/config.json`) overrides the bundled corpus.

The read-only MCP server (`ombh mcp`) adds allowlisted skill tools: `list_skills`, `show_skill`, `route_skills`, `validate_skills` and `export_preview` (computes the export plan without writing anything). All ten MCP tools are read-only; only the invocation log is written.

### Payload library (PayloadsAllTheThings)

Bundled payload sets are curated from [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT): `sqli.error`, `sqli.time`, `sqli.auth_bypass`, `xss`, `ssti`, `cmdi`, `path_traversal`, `ldap`, `nosql`, `crlf`, `open_redirect`, `ssrf`, `jwt.weak_secrets` and `cors.origins`, plus language-specific sets `ssti.python`, `ssti.php`, `ssti.ruby`, `ssti.asp`, `ssti.java`, `ssti.js`, `ssti.go`, `ssti.perl`, `xslt`, `php.type_juggling`, `deserialization.php`, `deserialization.python`, `deserialization.ruby`, `deserialization.java`, `deserialization.dotnet` and `deserialization.node`. If a local clone exists (sibling folder, `OMBH_PAYLOADS_DIR`, or `--source`), its Intruder wordlists are merged into the library automatically.

```bash
git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings.git ../PayloadsAllTheThings
python3 -m ombh payloads                       # categories, bundled/external counts
python3 -m ombh payloads --category ldap       # print payloads
python3 -m ombh payloads --search sleep        # substring search
```

### Security resource catalog (Awesome-Hacking)

Every "awesome list" linked from [Hack-with-Github/Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) (79 lists across 18 categories) is bundled as reference data in `ombh/resources.py` and mapped to the OmniBugHunter check areas it supports — web, api, auth, injection, business, wordlists, discovery, labs, AI and more. The full catalog is in [docs/RESOURCES.md](docs/RESOURCES.md).

```bash
python3 -m ombh resources                       # all 79 lists
python3 -m ombh resources --guide               # how each area maps to checks
python3 -m ombh resources --area auth           # lists that feed auth checks
python3 -m ombh resources --search "payloads"   # keyword search
```

### Agent tools and approvals

| Tool | Risk | Approval |
|---|---|---|
| `list_endpoints` | safe | none |
| `http_probe` | safe for GET/HEAD/OPTIONS, **active** for POST/PUT/PATCH | active calls require approval |
| `list_checks` | safe | none |
| `run_check` | active | requires approval |
| `run_checks` | active | requires approval; one failing check does not stop the rest |
| `search_payloads` | safe | none |
| `list_findings` | safe | none |
| `create_finding` | safe | none |
| `finish` | safe | none |

Tool arguments are validated against their schemas before execution, so a malformed call returns an actionable error the agent can correct on the next step. The same failing call is blocked after two attempts, unexpected router errors are recorded in the trace instead of crashing the run, and long conversations are compacted to stay within context. The agent has hard limits on steps (`--max-steps`) and spend (`--max-cost`); traces record every prompt, tool call, tool output and model usage in `--trace-dir`.

---

## Evaluation

`python3 evals/run_eval.py` starts the bundled OmniLab fixture (localhost only) and runs all active checks against it, scoring the output against `evals/golden.json` (40 expected findings + 3 negative controls).

Latest run on the repo:

```
Eval: target=http://127.0.0.1:<port> active=True requests=1583 elapsed=20.34s
Golden cases: 40  TP=40  FN=0  FP=0
Precision=1.000  Recall=1.000  F1=1.000  Controls passed=True
```

With a provider key, add `--llm openai:gpt-4o-mini` to also run AI triage over every finding and report schema-valid rate, agreement with confirmed findings, calls, cost and latency per finding. AI triage output is additionally exercised by the test suite through a local mock provider.

`evals/run_eval.py` exits non-zero if any golden case is missed, any control trips, or precision drops below 0.95, so it works as a regression gate in CI.

---

## Tests

```bash
python3 -m unittest discover -s tests -t .    # 160 tests, ~50s, no network or API keys needed
# or, with pytest:
python3 -m pytest -q
```

Coverage: scope guard, CVSS scoring and redaction, provider request/response formats for OpenAI-compatible, Anthropic and Gemini, retry + fallback chain, cost caps, trace contents, an end-to-end agent round trip over real HTTP to a local mock LLM server, tool approval and scope enforcement, triage schema validation/retries, reports, CLI pipeline, business-logic findings and the full golden eval.

---

## Project layout

```
ombh/
  cli.py                 CLI entry point
  scope.py               authorization gate, allowlist, rate limit, budget
  http.py                scope-guarded client, evidence capture
  models.py              Finding, CVSS 3.1, redaction
  store.py               findings store with dedupe
  scanner/
    base.py              check framework + registry
    discovery.py         safe crawl (links, forms, params, scripts)
    headers.py           headers, cookies, CORS, exposed files
    injection.py         SQLi, XSS, SSTI, command injection
    redirect.py          open redirect, SSRF canary
    authz.py             IDOR, forced browsing, mass assignment, JWT
    auth.py              enumeration, rate limit, session fixation
    api.py               GraphQL introspection, OpenAPI analysis
    business.py          price/qty/currency/pollution/race engine
    web.py               HTTP methods, LFI, CRLF, host header, CSRF, backups, NoSQL, XXE
    advanced.py          LDAP injection, HTTP parameter pollution
    languages.py         stack traces (Python/ASP.NET/Classic ASP/PHP/Ruby/Java/Node/Go/Perl), XSLT, deserialization (PHP/Python/Ruby/Java/.NET/Node)
    frameworks.py        framework debug portals, backup source disclosure, ASP.NET ViewState MAC, PHP type juggling
    engine.py            orchestration, stats, trace
  payloads.py            payload library (curated from PayloadsAllTheThings) + external corpus loader
  resources.py           security resource catalog from Awesome-Hacking mapped to check areas
  doctor.py              environment health checks
  init_cmd.py            engagement scaffolding (`ombh init`)
  mcp_server.py          read-only stdio MCP server (allowlisted tools)
  skills_export.py       legacy portable skills export helper
  skills/
    schema.py            strict YAML front-matter parser + skill validation
    loader.py            corpus loading and skills-dir resolution
    router.py            offline auto-routing (IDF-weighted field scoring)
    validator.py         validation gate (structure, schema, duplicates, safety, zero-dependency)
    store.py             atomic writes, timestamped backups/rollback, duplicate clustering
    exporter.py          multi-harness exporter (Claude Code, Codex, OpenCode, Hermes, AntiGravity)
    workspace.py         skills authoring workspace (`ombh skills init`)
  playbooks/             200 defensive skills in 20 domain folders + manifest.json
scripts/
  ombh.sh / ombh.ps1 / ombh.cmd   cross-shell launchers
  install.sh / install.ps1        one-command setup
assets/
  ombh-banner.jpg        README banner
  ombh-frameworks.jpg    language and framework coverage illustration
docs/
  CHECKS.md              check coverage matrix
  RESOURCES.md           Awesome-Hacking resource catalog and area map
  ai/
    providers.py         provider router, fallback, retries, cost, traces
    prompts.py           versioned prompt loader
    tools.py             typed tool schemas + approval gate
    agent.py             autonomous hunting loop
    triage.py            structured finding triage
  reporting/report.py    Markdown, JSON, SARIF, HackerOne
  lab/app.py             deliberately vulnerable local fixture (127.0.0.1 only)
  evals.py               golden-set runner + scorer
  prompts/               planner.md, triage.md, playbooks/*.md (bundled in the package)
evals/                   golden.json, recipe.json, run_eval.py
tests/                   unittest suite
```

---

## Scope and limitations

- OmniBugHunter does **not** perform credential cracking, password brute force, default-credential guessing, DDoS or destructive requests. Authentication checks are bounded (a few requests) and use credentials you configure.
- Finding text and evidence can contain target data; traces and findings are written locally and are git-ignored in `engagements/`, `runs/`, `traces/` by default. Review reports before sharing.
- The bundled lab (`ombh lab`) is intentionally vulnerable and must never be exposed publicly; the command injection sink emulates `sleep` and does not execute a shell.
- Automated findings are leads. Validate each one manually and follow the program's disclosure rules before submitting.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, test commands and review expectations. Please report vulnerabilities in OmniBugHunter itself privately as described in [SECURITY.md](SECURITY.md).

## License

MIT — see `LICENSE`.
