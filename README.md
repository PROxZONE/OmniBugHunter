<div align="center">

![OmniBugHunter banner](assets/ombh-banner.png)

# OmniBugHunter

**Security testing for websites, APIs, servers, source code and Linux machines. It proves what it reports, and it only runs with permission.**

[![CI](https://github.com/PROxZONE/OmniBugHunter/actions/workflows/ci.yml/badge.svg)](https://github.com/PROxZONE/OmniBugHunter/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Checks](https://img.shields.io/badge/checks-88-blueviolet.svg)](docs/CHECKS.md)
[![Signatures](https://img.shields.io/badge/server%20signatures-208-ff69b4.svg)](docs/SERVERS.md)
[![Providers](https://img.shields.io/badge/LLM%20providers-12-orange.svg)](docs/AI.md#providers)
[![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)

[Quickstart](#quickstart) · [What it finds](#what-it-finds) · [Named bugs](docs/BUGS.md) · [Source code](docs/CODE.md) · [Government](docs/GOVERNMENT.md) · [Servers](docs/SERVERS.md) · [Benchmarks](docs/BENCHMARKS.md) · [AI agent](docs/AI.md) · [All docs](#documentation)

</div>

---

- **Finds real flaws.** 88 checks and 208 signatures: injection, access control, APIs, browser code, servers, open services, TLS, DNS and leaks.
- **Front end and back end together.** `ombh scan --code` reads the source code too, and tests the addresses it finds there on the running site.
- **Knows published bugs.** 104 famous bugs from Heartbleed to the XZ backdoor in a catalogue that says what finds them. Two commands download more than 295,000 package advisories and all 61,000 critical entries of the National Vulnerability Database, and everything is compared on your own computer.
- **Proves them.** The server must solve a random calculation, call back, or show one test account the data of another. No AI is needed for this.
- **Built for public bodies too.** Agencies can test their own systems at full depth. Outside researchers get the rules of 39 official programs and gentle limits.
- **Safe by design.** Scope, speed, budget and approvals are enforced in code, not in a prompt.
- **Works everywhere.** Plain Python without extra packages. Add any of 12 AI providers if you want an agent that plans further tests.

> [!IMPORTANT]
> **Authorized testing only.** Test systems you own, or systems whose owner allows it in writing or in a published policy. The engine does not start without `"authorized": true` and an `authorization_note`, and it blocks every address that is not listed. Without `--active` it only reads.

## Measured, not promised

These are vulnerable apps written by other people, with a published list of their flaws. "Before" is this repository before the engine was rebuilt.

| Practice target | Before | Now |
|---|---|---|
| OWASP Benchmark for Python, 264 real flaws | 30 found (11%) | **221 found (84%)** |
| The same benchmark, 452 safe look-alikes | 0 false alarms | **0 false alarms** |
| DSVW, a vulnerable web app | 8 of 19 | **18 of 19** |
| VAmPI, a vulnerable REST API | 2 of 8 | **8 of 8** |
| Source code of the OWASP Benchmark for Python, 452 real flaws | no code scanner | **413 found (91%)**, 11% false alarms |
| Source code of the OWASP Benchmark for Java, 1,415 real flaws | no code scanner | **1,342 found (95%)**, 22% false alarms |

No scanner finds every bug, and this one does not either. The engine was improved while looking at these apps, so expect less on an app it has never seen. [docs/BENCHMARKS.md](docs/BENCHMARKS.md) lists what is still missed and how to repeat the test.

## Quickstart

You need Python 3.10 or newer, nothing else.

```bash
git clone https://github.com/PROxZONE/OmniBugHunter.git
cd OmniBugHunter
pip install -e .          # optional: without it, write "python3 -m ombh" instead of "ombh"
```

**Try it on a practice site.** This starts a small vulnerable portal on your own computer:

```bash
ombh lab --site agency --config practice &
ombh scan --scope practice/scope.json --recipe practice/recipe.json --active --intrusive --html report.html
```

**Test your own site:**

```bash
cp scope.example.json scope.json        # fill in: targets, authorization_note
ombh scan --scope scope.json                                   # look only
ombh scan --scope scope.json --active --html report.html       # the normal test
```

**Test the front end, the back end and the machine:**

```bash
ombh intel update --advisories --nvd 2002-2026                 # once: published problems of packages and servers
ombh scan --scope scope.json --active --code ./my-project --html report.html   # running site and source code
ombh code ./my-project --html code.html                        # source code only, needs no running site
ombh host --html host.html                                     # this Linux machine: packages, processor, settings
ombh bugs show heartbleed                                      # what finds a certain bug?
```

**Let an AI agent dig deeper** (needs a key from one provider, or a local Ollama model):

```bash
export ANTHROPIC_API_KEY=...            # or OPENAI_API_KEY, GEMINI_API_KEY, ...
ombh hunt --scope scope.json --recipe recipe.example.json --active --max-steps 10 --max-cost 1.0 --html report.html
```

The agent asks before every request that sends test values. `--yes-active` approves them in advance. Launchers for sh, PowerShell and cmd are described in [docs/CLI.md](docs/CLI.md#cross-shell-launchers).

## The report

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/report-dark.png">
  <img alt="HTML report of a scan of the practice portal: 4 critical, 11 high, 10 medium, 3 low and 2 info findings, and a table with problem, place and fix" src="assets/report-light.png">
</picture>

One HTML file that works offline, on a phone and in print. Also available: Markdown, JSON, SARIF 2.1.0 for code-scanning dashboards, a HackerOne submission, and a disclosure report for public bodies. Each one says "Tested with OmniBugHunter by PROxZONE". Every finding has a CVSS score, a CWE number, evidence without secrets, and a fix. Findings that attackers already use, according to CISA's catalog, are marked and come first.

## What it finds

| Topic | Examples |
|---|---|
| **Injection** | SQL (error, boolean-blind, UNION, time, out-of-band and second-order, across a dozen databases), NoSQL, OS commands, code, templates, XSS (reflected, stored, DOM), path traversal, XXE, XPath, LDAP, XSLT, SSI/ESI, Log4Shell, Shellshock, Struts, Spring4Shell |
| **Access control** | One user reads or changes another user's data, hidden admin fields, missing login, ways around a 403 page |
| **Login and tokens** | JWT (unsigned, guessable key, algorithm confusion), OAuth, SAML signature wrapping, second factor, padding oracle, guessable sessions, session fixation, user enumeration, password-reset poisoning, CSRF, WebSocket hijacking |
| **APIs** | OpenAPI and GraphQL discovery, schema exposure, unlimited batches, JSONP, CORS |
| **Business logic** | Changed prices, amounts and currencies, duplicate fields, race conditions, skipped steps, requests that work twice |
| **Browser code** | DOM XSS, prototype pollution, `postMessage`, DOM clobbering, old libraries |
| **AI applications** | Prompt injection by chat and through stored documents, tools that follow foreign orders, answers that run as script |
| **Web and app servers** | 49 products with versions, open consoles (Tomcat, JBoss, WebLogic, Jenkins, Kubernetes), debug pages, request smuggling, TLS with Heartbleed, POODLE, DROWN, ROBOT and others |
| **Network and names** | Open databases and admin services on listed ports, subdomain takeover, SPF, DMARC, DNSSEC |
| **Leaks** | Source code, backups, `.env`, private keys, tokens in JavaScript, personal data, stack traces |
| **Source code** (`ombh code`) | Paths from user input to dangerous calls in 7 languages, memory mistakes in C and C++, secrets, weak cryptography, races, vulnerable and malicious packages, build pipelines, Docker, Kubernetes, Terraform ([details](docs/CODE.md)) |
| **This computer** (`ombh host`) | Missing security updates, Spectre and other processor flaws, ways out of a container, unsafe settings |
| **Languages** | Python, PHP, Ruby, ASP.NET, classic ASP, Java, Node.js, Go, Perl, with Rails, Laravel, Spring and more |

The full list, with risk level and CWE, is in [docs/CHECKS.md](docs/CHECKS.md). [docs/BUGS.md](docs/BUGS.md) says for 104 named bugs and 90 classes of mistakes how sure the result is, and which ones no software can test.

## For government agencies

**Your own systems:** `ombh programs --scope owner` writes a scope file for a full test, including internal networks and app servers on other ports. It asks for the asset record or contract, and for a test window. `ombh diff` shows what changed since the last scan, and `ombh compliance` counts findings by OWASP Top 10:2025 and NIST SP 800-53 control. `ombh load` capacity-tests a system you own and stops the moment it shows strain ([details](docs/LOAD.md)).

**Other people's systems:** a scan of a government address does not start until the scope file names the policy, contract or ownership that allows it. Under a public policy it runs at two requests per second at most and stops when it reaches personal data.

Read [docs/GOVERNMENT.md](docs/GOVERNMENT.md) first. It has a checklist for agencies.

## Safety rules in the code

| Rule | How it works |
|---|---|
| Scope | Every request, redirect and agent call passes the same guard. Encoded paths and private addresses behind a public name are caught. Cloud metadata addresses are always blocked |
| Risk levels | `safe` checks read. `active` needs `--active`. Checks that write or upload also need `--intrusive` |
| Load | Speed limit, request budget and time window. It slows down when the server asks, and stops when the server no longer answers |
| Evidence | Passwords, tokens and personal numbers are masked in findings and reports |
| AI agent | It has no more rights than a scan. Active tools need your approval, and spending is capped |
| Never | Password guessing, denial of service, exploit code. There is no option for them |

## AI is optional

`ombh hunt` adds an agent that reads the scan results and plans further tests. `ombh triage` explains and ranks findings. Both work with OpenAI, Anthropic Claude, Google Gemini, OpenRouter, Groq, DeepSeek, Mistral, Together, xAI, Fireworks, a local Ollama or anything through LiteLLM, with automatic fallback, a cost cap and a full trace of every call. Details: [docs/AI.md](docs/AI.md).

## Also included

- **200 defensive playbooks** in 20 domains, with a validation gate and an exporter for Claude Code, Codex, OpenCode, Hermes and AntiGravity: `ombh skills list` ([details](docs/AI.md#defensive-skills-framework-200-skills-20-domains))
- **Read-only MCP server**, so other AI tools can read findings and playbooks: `ombh mcp`
- **30 payload sets** curated from PayloadsAllTheThings, which can grow with a local copy: `ombh payloads` ([details](docs/CHECKS.md#payload-library))
- **79 security resource lists** from Awesome-Hacking, mapped to checks: `ombh resources` ([catalog](docs/RESOURCES.md))
- **Templates:** your own, or simple nuclei HTTP templates: `ombh templates import` ([details](docs/SERVERS.md#own-templates))
- **Three practice sites** (shop, public agency, named bugs) with a golden test set: `ombh lab`, `ombh eval`
- **A test plan from the catalogue:** `ombh bugs matrix --csv plan.csv` multiplies every class of mistake by the kinds of systems it occurs in
- **Workspace and health check:** `ombh init`, `ombh doctor`

## Compared with Claude-BugHunter

[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) is a good project with another focus. It gives an AI coding tool knowledge about bug hunting. OmniBugHunter is a scanner that can use an AI. This table was made from its public repository on 2026-12-24 (commit `03d9b39`). We have not run it on the benchmarks above, so there is no score to compare.

| | Claude-BugHunter | OmniBugHunter |
|---|---|---|
| Main idea | 88 skills and 17 commands that guide an AI, plus a Python engine | 88 checks that run by themselves, a source code scanner, plus an optional AI agent |
| Knowledge base | 681 patterns from disclosed reports | 208 server signatures, 200 defensive playbooks, 194 catalogue entries, published advisories, CISA and retire.js data |
| AI models | AI coding tools such as Claude Code | 12 providers, or none |
| Government | Listed as open in its roadmap | Permission gate, 39 programs, own-system mode, NIST and OWASP counts |
| Report platforms | Works with HackerOne through an MCP server | Writes a HackerOne text. You submit it yourself |
| Quality checks | Own evaluation set | Own evaluation set and three outside benchmarks |

If you hunt with Claude Code and want written know-how from past reports, theirs is stronger. If you want a scan that repeats, proves and measures, use this one. You can use both.

## Documentation

| Page | Content |
|---|---|
| [CHECKS.md](docs/CHECKS.md) | Every check, how findings are proved, depth, languages, payloads |
| [BUGS.md](docs/BUGS.md) | Named bugs and classes: what finds them, how sure, what cannot be tested; published advisories |
| [CODE.md](docs/CODE.md) | Source code scanner, front end and back end together, checking a computer |
| [GOVERNMENT.md](docs/GOVERNMENT.md) | Own systems, disclosure programs, checklist |
| [SERVERS.md](docs/SERVERS.md) | Web servers, app servers, open services, TLS, templates |
| [CONFIGURATION.md](docs/CONFIGURATION.md) | Scope file and recipe file |
| [CLI.md](docs/CLI.md) | All commands, history and comparison, launchers |
| [LOAD.md](docs/LOAD.md) | Capacity / load testing your own systems (not a DoS tool) |
| [AI.md](docs/AI.md) | Providers, agent, approvals, playbooks, skills |
| [BENCHMARKS.md](docs/BENCHMARKS.md) | Results, known gaps, how to repeat them, tests |
| [RESOURCES.md](docs/RESOURCES.md), [skills.md](docs/skills.md) | Security resource lists, catalog of defensive skills |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | How a scan runs, how to add a check, project layout |
| [CHANGELOG.md](CHANGELOG.md) | What changed |

## Scope and limitations

- OmniBugHunter does **not** perform credential cracking, password brute force, default-credential guessing, DDoS or destructive requests. Authentication checks are bounded (a few requests) and use credentials you configure.
- Findings are leads. Check each one by hand, and follow the program's disclosure rules before you submit it.
- **No program finds all bugs.** Radio, chip and device firmware bugs and unknown bugs inside browser engines are outside its reach. [BUGS.md](docs/BUGS.md) names them.
- It does not run a browser. Pages that are built completely by JavaScript are read as code, so some of their flaws are missed.
- Business rules, unusual workflows and chains of small flaws still need a person.
- A clean report means "nothing found with these checks", not "secure".
- Finding text and evidence can contain target data. Traces and findings are written locally and are git-ignored in `engagements/`, `runs/`, `traces/` by default. Review reports before sharing.
- The practice sites (`ombh lab`) are vulnerable on purpose and must never be exposed publicly.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, test commands and review expectations. Please report vulnerabilities in OmniBugHunter itself privately as described in [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). Bundled data from other projects is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
