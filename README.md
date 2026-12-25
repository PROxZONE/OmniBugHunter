<div align="center">

![OmniBugHunter: finds security flaws and proves them, runs only with permission](assets/banner.jpg)

# OmniBugHunter

**Security testing for websites, APIs, servers, source code and Linux machines. It proves what it reports, and it only runs with permission.**

[![CI](https://github.com/PROxZONE/OmniBugHunter/actions/workflows/ci.yml/badge.svg)](https://github.com/PROxZONE/OmniBugHunter/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f)](LICENSE)
[![Python 3.10 to 3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776ab?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Dependencies](https://img.shields.io/badge/dependencies-none-2ea44f)](pyproject.toml)
[![Last commit](https://img.shields.io/github/last-commit/PROxZONE/OmniBugHunter)](https://github.com/PROxZONE/OmniBugHunter/commits/main)
[![Stars](https://img.shields.io/github/stars/PROxZONE/OmniBugHunter)](https://github.com/PROxZONE/OmniBugHunter/stargazers)
[![Open issues](https://img.shields.io/github/issues/PROxZONE/OmniBugHunter)](https://github.com/PROxZONE/OmniBugHunter/issues)
[![Pull requests welcome](https://img.shields.io/badge/PRs-welcome-2ea44f)](CONTRIBUTING.md)

[![Checks](https://img.shields.io/badge/checks-88-1b64be)](docs/CHECKS.md)
[![Signatures](https://img.shields.io/badge/server%20signatures-208-1b64be)](docs/SERVERS.md)
[![Named bugs](https://img.shields.io/badge/named%20bugs-104-1b64be)](docs/BUGS.md)
[![Bug classes](https://img.shields.io/badge/bug%20classes-90-1b64be)](docs/BUGS.md)
[![Package advisories](https://img.shields.io/badge/package%20advisories-295%2C000%2B-1b64be)](docs/BUGS.md#hundreds-of-thousands-of-published-bugs)
[![Critical NVD entries](https://img.shields.io/badge/critical%20NVD%20entries-61%2C000%2B-1b64be)](docs/BUGS.md#hundreds-of-thousands-of-published-bugs)
[![Official programs](https://img.shields.io/badge/official%20programs-39-1b64be)](docs/GOVERNMENT.md)
[![Playbooks](https://img.shields.io/badge/defensive%20playbooks-200-1b64be)](docs/skills.md)
[![Practice sites](https://img.shields.io/badge/practice%20sites-3-1b64be)](docs/BENCHMARKS.md#golden-set)
[![Providers](https://img.shields.io/badge/LLM%20providers-12-1b64be)](docs/AI.md#providers)

[![OWASP Top 10:2025](https://img.shields.io/badge/OWASP%20Top%2010-2025-444c56?logo=owasp&logoColor=white)](docs/GOVERNMENT.md)
[![OWASP API Security Top 10:2023](https://img.shields.io/badge/OWASP%20API%20Top%2010-2023-444c56?logo=owasp&logoColor=white)](docs/GOVERNMENT.md)
[![CWE](https://img.shields.io/badge/CWE-mapped-444c56)](docs/CHECKS.md)
[![CVSS 3.1](https://img.shields.io/badge/CVSS-3.1-444c56)](docs/CHECKS.md)
[![NIST SP 800-53](https://img.shields.io/badge/NIST-SP%20800--53-444c56)](docs/GOVERNMENT.md)
[![CISA KEV](https://img.shields.io/badge/CISA-KEV%20catalog-444c56)](docs/SERVERS.md)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-444c56)](docs/CLI.md)
[![MCP server](https://img.shields.io/badge/MCP-read--only%20server-444c56)](docs/AI.md)

[Quickstart](#quickstart) · [How it works](#how-it-works) · [What it finds](#what-it-finds) · [Named bugs](docs/BUGS.md) · [Source code](docs/CODE.md) · [Government](docs/GOVERNMENT.md) · [Servers](docs/SERVERS.md) · [Benchmarks](docs/BENCHMARKS.md) · [AI agent](docs/AI.md) · [All docs](#documentation)

![Terminal: a scan of a practice site runs 88 checks and lists 29 findings, among them SQL injection, Shellshock and forged SAML logins, most of them marked as confirmed](assets/demo.gif)

<sub>Real output of a scan of the practice site that comes with the tool, played faster.</sub>

</div>

<table>
<tr>
<td width="33%" valign="top">
<img src="assets/icons/web.svg" width="36" height="36" alt=""><br>
<b>Finds real flaws</b><br>
88 checks and 208 signatures: injection, access control, APIs, browser code, servers, open services, TLS, DNS and leaks.
</td>
<td width="33%" valign="top">
<img src="assets/icons/code.svg" width="36" height="36" alt=""><br>
<b>Front end and back end together</b><br>
<code>ombh scan --code</code> reads the source code too, and tests the addresses it finds there on the running site.
</td>
<td width="33%" valign="top">
<img src="assets/icons/bugs.svg" width="36" height="36" alt=""><br>
<b>Knows published bugs</b><br>
104 famous ones from Heartbleed to the XZ backdoor, more than 295,000 package advisories and all 61,000 critical entries of the NVD. Compared on your own computer.
</td>
</tr>
<tr>
<td width="33%" valign="top">
<img src="assets/icons/proof.svg" width="36" height="36" alt=""><br>
<b>Proves them</b><br>
The server must solve a random calculation, call back, or show one test account the data of another. No AI is needed for this.
</td>
<td width="33%" valign="top">
<img src="assets/icons/scope.svg" width="36" height="36" alt=""><br>
<b>Safe by design</b><br>
Scope, speed, budget and approvals are enforced in code, not in a prompt.
</td>
<td width="33%" valign="top">
<img src="assets/icons/public.svg" width="36" height="36" alt=""><br>
<b>Built for public bodies too</b><br>
Agencies can test their own systems at full depth. Outside researchers get the rules of 39 official programs and gentle limits.
</td>
</tr>
<tr>
<td width="33%" valign="top">
<img src="assets/icons/host.svg" width="36" height="36" alt=""><br>
<b>Checks the machine itself</b><br>
<code>ombh host</code> compares installed packages, processor flaws and settings of a Linux computer. It only reads.
</td>
<td width="33%" valign="top">
<img src="assets/icons/report.svg" width="36" height="36" alt=""><br>
<b>Reports people can use</b><br>
One HTML file with risk, place, evidence and fix. Also Markdown, JSON, SARIF, HackerOne text and a disclosure report.
</td>
<td width="33%" valign="top">
<img src="assets/icons/agent.svg" width="36" height="36" alt=""><br>
<b>AI only if you want it</b><br>
Plain Python without extra packages. Add any of 12 AI providers if you want an agent that plans further tests.
</td>
</tr>
</table>

> [!IMPORTANT]
> **Authorized testing only.** Test systems you own, or systems whose owner allows it in writing or in a published policy. The engine does not start without `"authorized": true` and an `authorization_note`, and it blocks every address that is not listed. Without `--active` it only reads.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/how-it-works-dark.png">
  <img alt="Four inputs (running site or API, source code, this Linux machine, published bugs) go into the engine. It asks for permission, looks for flaws, proves them and compares versions. It writes HTML, Markdown, JSON, SARIF, HackerOne and disclosure reports and a compliance count" src="assets/how-it-works-light.png">
</picture>

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains each step and how to add your own check.

## Measured, not promised

These are vulnerable apps written by other people, with a published list of their flaws. "Before" is this repository before the engine was rebuilt.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks-dark.png">
  <img alt="Bar chart of the share of known flaws found, now and before the engine was rebuilt. The table below has the same numbers" src="assets/benchmarks-light.png">
</picture>

| Practice target | Before | Now | False alarms now |
|---|---|---|---|
| OWASP Benchmark for Python, running site, 264 real flaws | 30 found (11%) | **221 found (84%)** | **0** of 452 safe look-alikes |
| DSVW, a vulnerable web app | 8 of 19 | **18 of 19** | not measured |
| VAmPI, a vulnerable REST API | 2 of 8 | **8 of 8** | not measured |
| Source code of the OWASP Benchmark for Python, 452 real flaws | no code scanner | **413 found (91%)** | 11% |
| Source code of the OWASP Benchmark for Java, 1,415 real flaws | no code scanner | **1,342 found (95%)** | 22% |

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

One HTML file that works offline, on a phone and in print. Also available: Markdown, JSON, SARIF 2.1.0 for code-scanning dashboards, a HackerOne submission, and a disclosure report for public bodies. Each one says "Tested with OmniBugHunter by PROxZONE". Findings that attackers already use, according to CISA's catalog, are marked and come first.

**Every finding explains itself.** It has a risk level, evidence without secrets, and a fix, together with its CWE number and, for many flaws, a CVSS 3.1 score. In this example the tool asked Bash to multiply two random numbers, and the page answered with the result:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/finding-dark.png">
  <img alt="One finding in the report: Shellshock, critical, CVSS 9.8, with address, what is wrong, what an attacker can do, how to fix it, OWASP, NIST and CWE labels, and the request and response that prove it" src="assets/finding-light.png">
</picture>

## Source code too

`ombh code` follows outside text through back end and front end, reads the versions of packages, and checks build pipelines, containers and cloud files. It runs nothing.

![Terminal: ombh code finds SQL injection, command injection, an unsafe GitHub workflow, old packages, guessable tokens and DOM XSS in a small shop](assets/terminal-code.png)

<details>
<summary><b>More pictures:</b> the report of a code scan, and a check of a Linux machine</summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/report-code-dark.png">
  <img alt="HTML report of the source code scan: 5 critical, 3 high, 2 medium and 1 low finding with file, line and fix" src="assets/report-code-light.png">
</picture>

![Terminal: ombh host lists installed packages with published security problems and the version that fixes them](assets/terminal-host.png)

</details>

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

### The bug catalogue

The catalogue says for every bug what finds it, and how certain that is. It also names the bugs that no software of this kind can test.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/coverage-dark.png">
  <img alt="Of 104 named bugs, 23 can be proved, 40 are likely results, 10 are hints and 31 cannot be tested. Of 90 classes of mistakes, 48 can be proved, 35 are likely results and 7 are hints" src="assets/coverage-light.png">
</picture>

![Terminal: ombh bugs show log4shell prints the CVE numbers, how sure the result is, what finds it, and since when it is used in attacks. ombh bugs list prints the catalogue](assets/terminal-bugs.png)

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

<div align="center">
<br>
<b>OmniBugHunter by <a href="https://github.com/PROxZONE">PROxZONE</a></b><br>
<sub>Test only what you own or what you may test. <a href="#quickstart">Start here</a> · <a href="docs/CLI.md">All commands</a> · <a href="SECURITY.md">Report a problem in this tool</a></sub>
</div>
