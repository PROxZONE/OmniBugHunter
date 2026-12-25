# Benchmarks and tests

A scanner should be measured on apps that its authors did not write. These three are vulnerable on purpose and come with a list of their flaws. Results from 2026-12-25, on a machine with 4 processor cores.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/benchmarks-dark.png">
  <img alt="Bar chart of the share of known flaws found, now and before the engine was rebuilt. The tables on this page have the same numbers" src="../assets/benchmarks-light.png">
</picture>

| App | What it is | Before | Now | False alarms now |
|---|---|---|---|---|
| [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython) | 716 of its 1230 test pages: 264 with a real flaw, 452 safe look-alikes | 30 of 264 | **221 of 264** | **0 of 452** |
| [DSVW](https://github.com/stamparm/DSVW) | Small web app, crawled without help | 8 of 19 | **18 of 19** | not measured |
| [VAmPI](https://github.com/erev0s/VAmPI) | REST API with two user accounts | 2 of 8 | **8 of 8** | not measured |

"Before" is commit `e6a0ead`, the version before the engine was rebuilt. It had no false alarms on the OWASP cases either, but it reported 58 template injections there that do not exist. DSVW and VAmPI have no list of safe pages, so false alarms cannot be counted.

### OWASP Benchmark by category

| Category | Real flaws | Before | Now | Safe cases | False alarms now |
|---|---|---|---|---|---|
| Command injection | 13 | 8 | 11 | 7 | 0 |
| Code injection | 20 | 0 | 18 | 33 | 0 |
| Deserialization | 18 | 0 | 15 | 36 | 0 |
| LDAP injection | 16 | 0 | 12 | 13 | 0 |
| Path traversal | 65 | 0 | 44 | 103 | 0 |
| Open redirect | 13 | 0 | 10 | 21 | 0 |
| Secure cookie flag | 24 | 0 | 24 | 15 | 0 |
| SQL injection | 5 | 3 | 5 | 11 | 0 |
| XPath injection | 51 | 0 | 46 | 135 | 0 |
| Cross-site scripting | 31 | 19 | 28 | 58 | 0 |
| XML external entities | 8 | 0 | 8 | 20 | 0 |
| **All** | **264** | **30 (11%)** | **221 (84%)** | **452** | **0** |

By the benchmark's own score (hit rate minus false-alarm rate, averaged over the categories) this is 87%, up from 17%. The scan took 217,344 requests and about 8 minutes.

### Read these numbers with care

- **Only reports of the tested kind count,** as in the official scorecard. The scan also made other remarks on these pages: cookies without `SameSite`, missing headers, error pages with source code, an open debug console and XML parsers that expand entities. It reported no other kind of injection on a page.
- **The engine was improved while looking at these apps.** On an app it has never seen, expect a lower hit rate.
- **Three OWASP categories (514 pages) are left out:** weak hashes, weak random numbers and trust boundaries. They are visible only in the source code, not from outside.
- **For the OWASP Benchmark the list of inputs comes from the benchmark's own crawler file**, so this measures detection and not crawling. DSVW and the practice sites test crawling.
- **All access rules, time limits and speed limits are off here.** On a real system the scope file slows the scan down.

### What is still missed

- 32 of the 43 missed cases take the *name* of a parameter or header as input. That is only tested with `--depth deep`, because it multiplies the number of requests.
  Measured on only those cases: `--depth deep` finds 27 of the 35 real ones instead of 3, with no false alarm on the 39 safe ones. The 8 it still misses go through the name of a header. The whole benchmark was not run in this mode, because it takes many times longer.
- 10 path traversal cases open the file for writing. The scanner does not try that, because it could overwrite real files.
- 1 deserialization case (YAML).
- DSVW: parameter pollution on the login page.

### Repeat it

This needs Linux and root. The vulnerable apps run as the user `nobody`, in a network of their own without any route to other machines.

```bash
python3 evals/external/run.py setup --dir ~/ombh-bench      # downloads the apps at fixed versions
sudo python3 evals/external/run.py all --dir ~/ombh-bench
```

Add `--engine PATH` to score another checkout, for example an older version. `owasp --limit 3` is a quick look with three cases per category. This repeats the measurement of the "name" cases:

```bash
sudo python3 evals/external/run.py owasp --dir ~/ombh-bench --style name --scan-kwargs '{"depth": "deep"}'
```

## Source code

`ombh code` was measured on the source of two OWASP Benchmarks, on 2026-12-25. The files are only read, never run.

| | Real flaws found | False alarms on safe pages |
|---|---|---|
| [Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython), all 1,230 pages | **413 of 452 (91%)** | 85 of 778 (11%) |
| [Benchmark for Java](https://github.com/OWASP-Benchmark/BenchmarkJava) 1.2, all 2,740 pages | **1,342 of 1,415 (95%)** | 291 of 1,325 (22%) |

| Category | Python: found | Python: false alarms | Java: found | Java: false alarms |
|---|---|---|---|---|
| Command injection | 11 of 13 | 0 of 7 | 126 of 126 | 55 of 125 |
| Code injection | 18 of 20 | 6 of 33 | | |
| Weak encryption | | | 97 of 130 | 0 of 116 |
| Deserialization | 18 of 18 | 12 of 36 | | |
| Weak hash | 71 of 71 | 0 of 80 | 89 of 129 | 0 of 107 |
| LDAP injection | 12 of 16 | 3 of 13 | 27 of 27 | 11 of 32 |
| Path traversal | 44 of 65 | 14 of 103 | 133 of 133 | 53 of 135 |
| Open redirect | 12 of 13 | 2 of 21 | | |
| Secure cookie flag | 24 of 24 | 0 of 15 | 36 of 36 | 0 of 31 |
| SQL injection | 5 of 5 | 0 of 11 | 272 of 272 | 92 of 232 |
| Trust boundary | 17 of 18 | 6 of 19 | 83 of 83 | 18 of 43 |
| Weak random numbers | 99 of 99 | 0 of 227 | 218 of 218 | 0 of 275 |
| XPath injection | 46 of 51 | 27 of 135 | 15 of 15 | 13 of 20 |
| Cross-site scripting | 28 of 31 | 8 of 58 | 246 of 246 | 49 of 209 |
| XML external entities | 8 of 8 | 7 of 20 | | |

- **Reading code gives more false alarms than the live scan, which had none.** Many "safe" pages of the benchmark are safe because of a calculation that a person has to follow, such as a condition that is never true. Use the live scan to prove what the code scan suspects.
- **The rules were improved while looking at these pages and at other practice projects.** Expect a lower hit rate on code they have never seen.
- Missed in Java: algorithm names that stand in a settings file.
- `--sure` hides hints. For Python it then finds 340 of 452, with 77 false alarms.

```bash
python3 evals/external/run.py code --dir ~/ombh-bench       # about a minute, no root needed
```

## Golden set

`python3 evals/run_eval.py` starts the bundled OmniLab fixture (localhost only) and runs all active checks against it, scoring the output against `evals/golden.json` (41 expected findings + 3 negative controls).

Latest run on the repo:

```
Eval: target=http://127.0.0.1:<port> active=True requests=5077 elapsed=58.39s
Golden cases: 41  TP=41  FN=0  FP=0
Precision=1.000  Recall=1.000  F1=1.000  Controls passed=True
```

With a provider key, add `--llm openai:gpt-4o-mini` to also run AI triage over every finding and report schema-valid rate, agreement with confirmed findings, calls, cost and latency per finding. AI triage output is additionally exercised by the test suite through a local mock provider.

`evals/run_eval.py` exits non-zero if any golden case is missed, any control trips, or precision drops below 0.95, so it works as a regression gate in CI. The `cmdi` check goes a little over the time budget of 10 seconds in this output, because it waits several times on purpose to prove a blind flaw.

## Tests

```bash
python3 -m unittest discover -s tests -t .    # 328 tests, about 4 minutes, no network or API keys needed
# or, with pytest:
python3 -m pytest -q
```

Coverage: scope guard, CVSS scoring and redaction, provider request/response formats for OpenAI-compatible, Anthropic and Gemini, retry + fallback chain, cost caps, trace contents, an end-to-end agent round trip over real HTTP to a local mock LLM server, tool approval and scope enforcement, triage schema validation/retries, reports, CLI pipeline, business-logic findings, the government permission rules, server and service checks, scan history, two more practice sites with fixed twins that must stay quiet, the source code scanner with a wrong and a right example for every rule, the advisory database, the check of the own computer, the documentation itself and the full golden eval.
