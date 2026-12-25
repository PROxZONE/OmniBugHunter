# Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/how-it-works-dark.png">
  <img alt="Four inputs go into the engine, which asks for permission, looks for flaws, proves them, compares versions and writes reports" src="../assets/how-it-works-light.png">
</picture>

## How a scan runs

```
scope.json ─► ScopeGuard (permission, targets, speed, budget, time window)
                   │  every request passes here, also those of the AI agent
                   ▼
recipe.json ─► Discovery ─► Insertion points ─► Checks ─► Findings ─► Reports, history, diff
               pages, forms,  query, form, JSON,  proof with  dedupe,      HTML, Markdown, JSON,
               scripts, API   path, cookies,      random      CVSS, KEV,   SARIF, HackerOne, VDP
               descriptions   headers             values      masking
```

1. **Scope** (`scope.py`, `gov/`): decides what may run at all. There is no way to send a request past it.
2. **Discovery** (`scanner/discovery.py`): reads pages, forms, scripts, sitemap, robots.txt, OpenAPI and GraphQL descriptions.
3. **Insertion points** (`scanner/insertion.py`): every place in a request that can hold a test value.
4. **Checks** (`scanner/*.py`): one class per check, run in parallel. An error in one check does not stop the others and is shown in the report.
5. **Findings** (`models.py`, `store.py`): masked, scored, and grouped when several addresses share one cause.

## Add a check

```python
from ..models import Finding
from .base import Check, ScanContext, register


@register
class MyCheck(Check):
    name = "my_check"
    bug_class = "misconfig.example"
    risk = "active"              # safe, active or intrusive
    needs = ()                   # for example ("state_change",)
    description = "One sentence for people who do not know the topic"

    def run(self, ctx: ScanContext) -> list[Finding]:
        response = ctx.client.get(ctx.base_url)      # passes the scope guard
        ...
```

Then add it to a topic in `scanner/catalog.py`, plant the flaw in a practice site, add a fixed twin that must stay quiet, and update the table in `docs/CHECKS.md` with `ombh checks --markdown`.

## What is inside

The base parts of the tool. What was added later (servers, government mode, history, templates and more) is listed in the [changelog](../CHANGELOG.md), and every check is in [CHECKS.md](CHECKS.md).

| Area | Capability |
|---|---|
| **HTTP engine** | Scope guard (allowlist, exclusions, wildcard subdomains, SSRF/metadata block), token-bucket rate limit, request budget, timeouts, no auto-redirect across scope, evidence capture with header redaction |
| **Checks (deterministic)** | `sqli` (error + time), `xss` (reflected), `ssti`, `cmdi` (time-based), `ssrf` (in-process canary), `open_redirect`, `idor` (two-identity BOLA), mass assignment, forced browsing, `jwt` (alg=none, weak HS256 secret, expired accepted), user enumeration, session fixation, missing rate limit, `business_logic` (price tampering, quantity tampering, unbounded quantity, currency swap, duplicate-key pollution, race conditions), `headers`, `cookies`, `cors`, `exposed_files`, `graphql`, `openapi`, `http_methods` (TRACE, dangerous verbs), `path_traversal` (LFI), `crlf_injection`, `host_header` (password-reset poisoning), `csrf`, `backup_files` (SQL dumps, backups, VCS metadata), `nosqli` (error-based), `xxe` (file + OOB canary), `framework_debug` (Go pprof/expvar, Rails info, Laravel Ignition/Debugbar, Spring Actuator, Jolokia), `source_disclosure` (PHP/ASP/ASP.NET/Python/Ruby/JSP/Perl backup suffixes and NTFS ADS), `viewstate` (ASP.NET ViewState MAC validation), `type_juggling` (PHP loose-comparison login bypass) — see [docs/CHECKS.md](CHECKS.md) for the full checklist mapping |
| **Business logic** | Recipe-driven multi-step flows: price = 0 / negative / 0.01 / tiny / -100000, quantity = 0 / -1 / -100 / 1e9 / 0.5, currency swap, duplicate JSON keys, concurrent race tests (gift cards, coupons, redemptions) with a safe-flow control that must stay silent |
| **AI layer** | Provider router with fallback chains, retries with backoff on 429/5xx, per-request max tokens, per-run cost cap, JSON-schema tool calling with argument validation, self-repair on tool errors (bounded repeated-call guard, per-check error isolation, context compaction), approval gate for active tools, full JSONL traces (prompts, tool calls, outputs, usage, cost) |
| **AI triage** | Strict structured output (`is_true_positive`, `confidence`, `severity`, `reason`, `reproduction_steps`, `remediation`), schema validation + one repair retry |
| **Reporting** | Markdown report, JSON, SARIF 2.1.0, HackerOne-style submission, CVSS 3.1 scoring, CWE mapping, evidence redaction |
| **Evals** | Golden set (41 cases + 3 negative controls) run against a bundled deliberately-vulnerable local fixture; precision / recall / F1, per-check latency, optional LLM triage metrics |
| **Resources** | Curated catalog of 79 security lists from [Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) mapped to OmniBugHunter check areas (`ombh resources`, [docs/RESOURCES.md](RESOURCES.md)) |
| **Prompts** | Versioned prompt files (`ombh/prompts/planner.md`, `ombh/prompts/triage.md`) and model-agnostic playbooks (`ombh/prompts/playbooks/*.md`) |
| **Defensive skills** | 200 structured defensive playbooks across 20 domains (`ombh/playbooks/<Domain>/*.md`) with YAML front matter, strict schema validation, offline auto-routing, duplicate clustering, a validation gate (schema, manifest, duplicates, offensive-content scan, zero-dependency import check), atomic writes with timestamped backups/rollback, and a multi-harness exporter for Claude Code, Codex, OpenCode, Hermes and AntiGravity |

## Project layout

```
ombh/
  cli.py, cli_more.py, cli_code.py    commands
  scope.py               authorization gate, allowlist, rate limit, budget, test window
  http.py                scope-guarded client, evidence capture
  dnsclient.py           small DNS client for mail, takeover and zone checks
  models.py              Finding, CVSS 3.1, redaction
  store.py               findings store with dedupe
  history.py             saved scans in SQLite, comparison of two scans
  compliance.py          OWASP Top 10:2025, OWASP API Top 10:2023, NIST SP 800-53
  nuclei_import.py       import of simple nuclei HTTP templates
  gov/
    policy.py            permission gate and gentle limits for public bodies
    programs.py, .json   39 official disclosure programs
    templates.py         ready-made scope files
  intel/                 CISA KEV, retire.js data, server version rules, bug catalogue
    advisories.py        local database of published advisories (OSV, NVD), matching
    versions.py          version order of PyPI, npm, Maven, Debian, Alpine and others
  bugs.py                catalogue of named bugs and classes: search, coverage, test plan
  hostcheck.py           read-only check of this computer
  code/
    scan.py              reads a project in two rounds, comments that switch findings off
    text.py              languages, comments, statements over several lines
    flows.py             follows values from outside into dangerous calls, also across files
    native.py            memory mistakes in C and C++
    rules.py             single patterns, each with a wrong and a right example
    files.py             Docker, Kubernetes, Terraform, workflows, mobile app files
    packages.py          lock files, comparison with the advisories
    routes.py            web addresses in the code, for the live scan
    slow_regex.py        regular expressions that can take for ever
  scanner/
    base.py              check framework + registry
    catalog.py           topic and CWE of every check, table for the docs
    engine.py            orchestration, stats, trace
    discovery.py         safe crawl (links, forms, params, scripts, sitemap)
    openapi.py           OpenAPI and Swagger documents to testable calls
    insertion.py         where test values can be placed
    analysis.py          comparing answers, repeated blind tests
    errors.py            error messages by component
    oob.py               own callback listener for blind bugs
    versions.py          version comparison
    signatures.py        signature engine, data/signatures/*.json
    infra.py             server versions, open services, TLS
    tls_attacks.py       Heartbleed, DROWN, ROBOT and other named TLS attacks
    named.py             Shellshock, Struts, Spring4Shell, Text4Shell
    smuggling.py         HTTP request smuggling by timing
    identity.py          OAuth, SAML, second factor, session numbers, padding oracle, workflows
    browser.py           prototype pollution, postMessage, DOM clobbering
    ai_apps.py           prompt injection through documents, unsafe model output
    stored_sql.py        second-order SQL injection
    perimeter.py         request filters, DNS rebinding
    domain.py            SPF, DMARC, DNSSEC, takeover, security.txt
    access.py            missing login, object ownership, 403 bypass, hidden fields
    client_side.py       DOM XSS, JSONP, secrets, source maps, old libraries, WebSocket
    edge.py              caches, uploads, password reset, AI chat, method override
    exposure.py          personal data and passwords in answers
    graphql.py           GraphQL discovery and settings
    jwt.py               token checks
    headers.py           headers, cookies, CORS, exposed files
    injection.py         SQLi, XSS, SSTI, command and code injection, XPath
    redirect.py          open redirect, SSRF
    authz.py             IDOR, forced browsing, mass assignment from the recipe
    auth.py              enumeration, rate limit, session fixation
    api.py               GraphQL introspection, OpenAPI analysis
    business.py          price/qty/currency/pollution/race engine
    web.py               HTTP methods, LFI, CRLF, host header, CSRF, backups, NoSQL, XXE
    advanced.py          LDAP injection, HTTP parameter pollution, SSI/ESI, Log4Shell
    languages.py         stack traces (Python/ASP.NET/Classic ASP/PHP/Ruby/Java/Node/Go/Perl), XSLT, deserialization (PHP/Python/Ruby/Java/.NET/Node)
    frameworks.py        framework debug portals, backup source disclosure, ASP.NET ViewState MAC, PHP type juggling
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
  ai/
    providers.py         provider router, fallback, retries, cost, traces
    prompts.py           versioned prompt loader
    tools.py             typed tool schemas + approval gate
    agent.py             autonomous hunting loop
    triage.py            structured finding triage
  reporting/
    report.py            Markdown, JSON, SARIF, HackerOne, disclosure report
    html.py              one-file HTML report
  lab/
    app.py               practice shop (127.0.0.1 only)
    agency.py            practice portal of a public body, with a fixed twin
    arena.py             practice site for the named bugs and newer checks, with a fixed twin
  evals.py               golden-set runner + scorer
  prompts/               planner.md, triage.md, playbooks/*.md (bundled in the package)
scripts/
  ombh.sh / ombh.ps1 / ombh.cmd   cross-shell launchers
  install.sh / install.ps1        one-command setup
assets/                  pictures: real output of the tool, and charts with the numbers of BENCHMARKS.md and BUGS.md
docs/                    the pages listed in the README
evals/                   golden.json, recipe.json, run_eval.py
  external/              scores against vulnerable apps written by other people
tests/                   unittest suite
```
