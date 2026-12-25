# Commands

Every command has its own help: `ombh <command> --help`.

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

### More commands

```
ombh checks     [--risk safe|active|intrusive] [--search Q] [--json|--markdown]
ombh programs   [id] [--search Q] [--country C] [--testing-only] [--scope id|owner|contract --out scope.json]
ombh history    [--engagement E] [--limit N] [--remove SCAN] [--json]
ombh diff       [OLD NEW] [--engagement E] [--fail-on-new] [--json]
ombh compliance --findings findings.json [--json]
ombh load       --scope S [--url U] [--ramp 1,5,10,25] [--stage-seconds N] [--max-error-rate R] [--out r.md] [--yes]
ombh intel      status | update | search WORDS
ombh intel      update --advisories [NAMES] | --system | --nvd YEARS [--min-score 9]
ombh bugs       list|show|search|package|coverage|matrix [WORDS] [--kind named|class] [--sure proof|likely|hint|no] [--compare CSV] [--json]
ombh code       PATH [--html R] [--sarif R] [--sure] [--fail-on high] [--recipe-out R] [--tests]
ombh host       [--html R] [--sarif R] [--fail-on high]
ombh templates  list | import FOLDER [--name NAME]
ombh report     --format vdp|html ...             (next to md, json, sarif, h1)
ombh lab        --site shop|agency|arena [--safe] [--config DIR]
```

### Options of `scan` and `hunt`

| Option | Meaning |
|---|---|
| `--active` | Send test values. Without it the scanner only reads |
| `--intrusive` | Together with `--active`: also run checks that write, upload or put load on the server. For a test copy or an agreed window |
| `--depth quick\|normal\|deep` | How much to try, see [CHECKS.md](CHECKS.md#depth) |
| `--checks a,b` / `--skip a,b` | Only these checks / all but these |
| `--code FOLDER` | Also read this source code, and test the addresses found in it on the running site ([CODE.md](CODE.md)) |
| `--html report.html` | One-file HTML report that works offline |
| `--append` | Keep the findings that the `--out` file already has. Without it the file only holds this scan |
| `--no-history` | Do not save the scan in `~/.ombh/history.sqlite3` |

### History: what changed since last time?

Every scan is saved in a small SQLite file on your computer. `ombh diff` compares two scans and shows new, still open and no longer found. A finding only counts as gone when the check that found it ran again. Otherwise it is listed as not tested again.

```bash
ombh history
ombh diff --engagement my-portal --fail-on-new    # exit code 1 for a new critical or high finding
```

`OMBH_DATA` moves the folder. Saved scans can contain details about weak points, so protect the file like a report.

## A full run on the first practice site

```bash
python3 -m ombh lab --port 8765 &
cp scope.example.json scope.json          # edit: targets, authorization_note
python3 -m ombh scan --scope scope.json --recipe recipe.example.json --active \
  --out findings.json --report report.md --sarif report.sarif
python3 -m ombh report --findings findings.json --format md --out report.md
```

With a provider key, the agent can continue from there:

```bash
export OPENAI_API_KEY=...          # or ANTHROPIC_API_KEY / GEMINI_API_KEY / ...
python3 -m ombh hunt --scope scope.json --recipe recipe.example.json --active \
  --model openai:gpt-4o-mini,anthropic:claude-sonnet-5-6 \
  --max-steps 10 --max-cost 1.0 --out findings.json --report report.md
```

`--yes-active` auto-approves active agent tools; without it the agent asks before every mutating request or check (and denies them in non-interactive shells).

## Cross-shell launchers

Run OmniBugHunter from any shell without activating a virtualenv (the launchers pick `.venv` if present, otherwise system Python):

| Shell | Run | Install / setup |
|---|---|---|
| POSIX sh / bash / zsh | `scripts/ombh.sh --help` | `scripts/install.sh` |
| PowerShell (Windows, macOS, Linux) | `./scripts/ombh.ps1 --help` | `./scripts/install.ps1` |
| Windows cmd | `scripts\ombh.cmd --help` | `scripts\install.ps1` |
| Any Python shell / REPL | `python -m ombh --help` | `pip install -e ".[dev]"` |

All launchers forward arguments unchanged to `python -m ombh` and work from any working directory.
