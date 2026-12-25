# Capacity and load testing

`ombh load` measures how a system copes with traffic and **stops the moment it shows strain**. Use it to find the point where your own service slows down or starts returning errors, so you can fix it before real users hit it.

## This is not a DDoS tool

A denial-of-service (DoS/DDoS) attack floods a target until it falls over. OmniBugHunter has no such mode, and never will. Flooding a service you do not own is a crime in almost every country, and the project does not add destructive behaviour.

The difference is the back-off. A load test raises traffic in stages and, after each stage, looks at the error rate and the response time. The moment the server shows strain — errors climb, it returns `429`/`503`, or latency spikes — the test **stops** and reports where that happened. Backing off instead of piling on is exactly what separates a measurement from an attack.

## Where it is allowed

Load testing needs the `load` capability, which the permission model grants only for systems you own or are contracted to test:

| Target | Load testing |
|---|---|
| Your own system (`authorized: true`) | Allowed |
| A government system you own or are contracted for | Allowed, with `program.type` owner/contract **and** `program.testing: "intrusive"` or `"load"` in `program.allow` |
| A public disclosure program (VDP / bug bounty) | **Never.** Public policies forbid load, so `ombh load` refuses |

The usual rules still apply: the authorization note, the scope allowlist, the SSRF/metadata block and the agreed test `window`. A data-changing method (POST/PUT/PATCH/DELETE) additionally needs the `state_change` capability; by default only `GET` and `HEAD` are used.

## How to run it

```bash
ombh load --scope scope.json --url https://app.example.test/ --ramp 1,5,10,25,50 --stage-seconds 10
```

- `--ramp` is the list of simultaneous-user counts to try, each a stage (default `1,2,5,10,20,50`).
- `--stage-seconds` is how long each stage runs (default 10).
- `--max-error-rate` stops the test when this share of responses fail (default `0.10`).
- `--out report.md` (or `.json`) writes the report; `--yes` skips the confirmation prompt (required when there is no terminal).

The command prints a stage-by-stage table and the highest throughput the system sustained before it began to struggle:

```
| Users | Requests | Errors | Throughput (req/s) | p50 ms | p95 ms | p99 ms |
|---:|---:|---:|---:|---:|---:|---:|
| 1  |  220 | 0 (0%)  |  219 |  4 |  5 |  5 |
| 5  | 1141 | 0 (0%)  | 1136 |  4 |  5 |  6 |
| 20 | 1986 | 1654 (83%) | 1370 | 4 | 25 | 30 |

Highest steady throughput: 1136 requests per second, at 5 simultaneous users.
Test ended because: the server returned 429/503 at 20 users (it asked us to slow down).
```

## Limits that always hold

Whatever the scope file or the flags ask for, the tool caps itself in code: at most 200 simultaneous users, at most 120 seconds per stage, at most 10 minutes in total, and an overall request ceiling. If the target stops answering, the shared failure counter ends the test. A capacity test shows where a system struggles; it is not proof of a vulnerability, so its results are not mixed into the scan findings.
