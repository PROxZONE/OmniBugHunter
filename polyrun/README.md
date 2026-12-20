# polyrun

Run scripts in many languages with one command. `polyrun` detects the language from the file extension or `#!` line, picks the interpreter installed on your machine, and passes your arguments straight through.

Supported out of the box: Python, PowerShell, Shell (bash/sh), Zsh, JavaScript, TypeScript, Go, Java, C, C++, Rust, Perl, Ruby, PHP, Lua and R.

It also ships `polyrun audit`, a static bug hunter that scans your source for SQL injection, command injection, hardcoded secrets, admin routes without authorization checks and more — without executing anything.

## Install

```sh
npm install        # install dependencies (commander)
npm link           # optional: put `polyrun` on your PATH
# or run it directly:
node bin/polyrun.js script.py
```

Requires Node.js 22.12+.

## Usage

```sh
polyrun hello.py                      # detect from .py and run with python3
polyrun script.ps1 -Name world        # anything after the file goes to the script
polyrun deploy.sh                     # detected from extension or shebang
polyrun --lang python -e "print(1)"   # inline code (needs --lang)
echo 'console.log(1)' | polyrun --lang javascript -   # code from stdin
polyrun --json --timeout 5 slow.py    # machine-readable result, 5s limit
polyrun --dry-run hello.c arg1        # show the command(s) without running
polyrun langs                         # list languages, interpreters, install hints
polyrun detect tool                   # print the detected language
polyrun audit src/                    # static bug hunt: SQLi, secrets, auth gaps...
polyrun audit --min high --json       # only high+ findings, machine-readable
polyrun audit --fail-on high          # CI gate: exit 1 on high+ findings
```

`polyrun <file>` is shorthand for `polyrun run <file>`. `polyrun` options go before the script file; everything after the file is passed to the script (`--` is accepted as a separator too).

### Commands

| Command | What it does |
| --- | --- |
| `polyrun run [options] <file> [args...]` | Run a file, or `--code`/stdin with `--lang` |
| `polyrun langs [--json]` | Show supported languages and which interpreters are available |
| `polyrun detect <file> [--json]` | Print the language for a file (extension, then shebang) |
| `polyrun audit [options] [paths...]` | Static bug hunt: scan source for security bugs |
| `polyrun audit --list-rules` | Print the audit rule catalog |

Run options: `-l, --lang <name>`, `-e, --code <code>`, `-n, --dry-run`, `--json`, `--timeout <seconds>`, `--cwd <dir>`.

### Output contract

- Human mode: the script's stdout/stderr stream straight through; polyrun prints nothing extra on success.
- `--json`: exactly one JSON object on stdout. On success: `{ ok, dryRun, language, runner, command, exitCode, signal, timedOut, durationMs, stdout, stderr }`. On a polyrun error: `{ ok: false, error, hint, exitCode }`. Script output is captured inside the object.
- `--dry-run` never executes anything, including compiled languages (it prints `compile && run`).
- No configuration file and no network access; flags are the whole interface.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Script succeeded (or `audit` found nothing at/above `--fail-on`) |
| `1+` | The script's own non-zero exit code, passed through unchanged; for `audit`, `1` means findings reached `--fail-on` |
| `2` | Usage error: bad flag, missing file, unknown language, undetectable file, invalid `--timeout`/`--cwd`/`--min`/`--fail-on` |
| `124` | `--timeout` was reached and the script was killed |
| `127` | No interpreter or compiler for the language was found on `PATH` (a hint shows how to install one) |

Errors go to stderr as `polyrun: <what failed>` with a `hint:` line for what to do next.

### Environment

- `NO_COLOR` disables color; color is only used on an interactive terminal (the `langs` status column and audit severity labels).
- Non-interactive runs never prompt. Piped stdin without a target file is treated as code (requires `--lang`).
- Compiled languages (C, C++, Rust) build in a temporary directory that is removed afterwards.

## Security audit (bug hunt)

`polyrun audit` is a static analyzer for your own source code. It flags likely security bugs by reading files — it never sends traffic, never executes your code and contains no exploit payloads. Use it to find and fix vulnerabilities before someone else does.

```sh
polyrun audit                      # scan the current directory
polyrun audit src/ scripts/run.py  # scan specific files or directories
polyrun audit --min high           # hide findings below high
polyrun audit --fail-on high       # exit 1 when a high/critical finding exists
polyrun audit --fail-on none       # always exit 0 (report only)
polyrun audit --json               # one JSON object with every finding
polyrun audit --list-rules         # rule ids, severities and titles
```

Directories named `node_modules`, `.git`, `dist`, `build`, `coverage`, `vendor`, `.venv`, `target` and similar are skipped, as are binary files and files over 2 MB. Append `# polyrun-ignore` or `// polyrun-ignore` to a line to skip it.

Output: `path:line`, rule id, severity, the offending line and a one-line fix hint. JSON mode:

```json
{
  "ok": false,
  "targets": ["src/"],
  "scannedFiles": 12,
  "min": "info",
  "failOn": "medium",
  "summary": { "info": 0, "low": 0, "medium": 1, "high": 2, "critical": 0, "total": 3 },
  "findings": [
    {
      "ruleId": "SQLI-INTERP",
      "severity": "critical",
      "title": "SQL statement built with interpolated or formatted values",
      "why": "...",
      "fix": "...",
      "path": "db/queries.py",
      "line": 14,
      "column": 5,
      "snippet": "cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")"
    }
  ]
}
```

Audit options: `--json`, `--min <info|low|medium|high|critical>` (default `info`), `--fail-on <severity|none>` (default `medium`), `--list-rules`.

### Rule catalog

| Rule | Severity | Detects |
| --- | --- | --- |
| `SQLI-CONCAT` | critical | SQL string built with `+` concatenation |
| `SQLI-INTERP` | critical | SQL built with f-strings, template literals, `.format()` or `%` |
| `SQLI-PHP` | critical | PHP `mysqli_query`/`pg_query` with `$var` inside double-quoted SQL |
| `CMD-INJECT` | high | `exec`/`os.system`/`subprocess` with interpolated or concatenated commands |
| `DYNAMIC-EVAL` | high | `eval(`, `exec(`, `new Function(` |
| `UNSAFE-DESERIALIZE` | high | `pickle.loads`, `yaml.load` without Loader, `unserialize($...)`, `ObjectInputStream` |
| `SECRET-HARDCODED` | high | hardcoded passwords, API keys, tokens, cloud key patterns, private-key headers |
| `AUTH-ADMIN` | high | `/admin` routes (Express, Flask, Spring) with no auth/admin middleware on the line |
| `TLS-OFF` | high | `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true` |
| `CRYPTO-WEAK` | medium | MD5/SHA-1 hashing, especially of passwords |
| `RANDOM-WEAK` | medium | `Math.random`/`random` used for tokens, sessions, ids |
| `TRAVERSAL-USER-PATH` | medium | file open/read using `req.params`/`request.args`/`$_GET` and similar |
| `SHELL-EVAL` | medium | `eval` in `.sh`/`.bash`/`.zsh` scripts |
| `DEBUG-EXPOSED` | low | Django `DEBUG = True`, Flask `app.run(debug=True)` |
| `CORS-WILD` | low | `Access-Control-Allow-Origin: *` or `origin: '*'` |
| `ENV-FILE` | info | `.env` files in the scanned tree (may contain secrets) |

The audit is heuristic (pattern-based), so it can miss things and occasionally flag safe code; treat findings as a review list, not a proof.

## Development

```sh
npm test
```
