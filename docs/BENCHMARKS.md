# Benchmarks and tests

A scanner should be measured on apps that its authors did not write. These three are vulnerable on purpose and come with a list of their flaws. Results from 2026-12-24, on a machine with 4 processor cores.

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

By the benchmark's own score (hit rate minus false-alarm rate, averaged over the categories) this is 87%, up from 17%. The scan took 200,564 requests and a little over 7 minutes.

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

## Golden set

`python3 evals/run_eval.py` starts the bundled OmniLab fixture (localhost only) and runs all active checks against it, scoring the output against `evals/golden.json` (41 expected findings + 3 negative controls).

Latest run on the repo:

```
Eval: target=http://127.0.0.1:<port> active=True requests=4432 elapsed=50.51s
Golden cases: 41  TP=41  FN=0  FP=0
Precision=1.000  Recall=1.000  F1=1.000  Controls passed=True
```

With a provider key, add `--llm openai:gpt-4o-mini` to also run AI triage over every finding and report schema-valid rate, agreement with confirmed findings, calls, cost and latency per finding. AI triage output is additionally exercised by the test suite through a local mock provider.

`evals/run_eval.py` exits non-zero if any golden case is missed, any control trips, or precision drops below 0.95, so it works as a regression gate in CI. The `cmdi` check goes a little over the time budget of 10 seconds in this output, because it waits several times on purpose to prove a blind flaw.

## Tests

```bash
python3 -m unittest discover -s tests -t .    # 239 tests, about 2 minutes, no network or API keys needed
# or, with pytest:
python3 -m pytest -q
```

Coverage: scope guard, CVSS scoring and redaction, provider request/response formats for OpenAI-compatible, Anthropic and Gemini, retry + fallback chain, cost caps, trace contents, an end-to-end agent round trip over real HTTP to a local mock LLM server, tool approval and scope enforcement, triage schema validation/retries, reports, CLI pipeline, business-logic findings, the government permission rules, server and service checks, scan history, a second practice site with a fixed twin that must stay quiet, the documentation itself and the full golden eval.
