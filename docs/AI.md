# AI agent, triage and providers

The scanner needs no AI. With a model you get two extras: `ombh hunt` lets an agent plan further tests, and `ombh triage` explains and ranks findings.

## Providers

Set any provider key in the environment (or Vault) and it is picked up automatically, or name a chain explicitly with `--model`:

```bash
--model anthropic:claude-sonnet-5-6,openai:gpt-4o-mini
--model openai:gpt-4o-mini --max-cost 0.5 --max-tokens 2048
--model ollama:llama3.1                                  # local, no key
--model litellm:openrouter/anthropic/claude-3.5-sonnet   # anything LiteLLM supports
```

| Provider | Env key | Default model | Protocol |
|---|---|---|---|
| `openai` | `OPENAI_API_KEY` (+ `OPENAI_BASE_URL` for compatible gateways) | `gpt-4o-mini` | Chat Completions |
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-5-6` | Messages API |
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

**Claude models:** the current models think before they answer, and this counts against `--max-tokens`. Keep it at 2048 or higher. If a model declines a request, the next one in the chain is tried.

## Agent tools and approvals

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

## What the agent may not do

The agent has no more rights than a scan with the same scope file:

- It cannot leave the listed targets. The scope guard sits in the HTTP client, not in the prompt.
- It only gets checks that your permission covers, and checks that change data only when you started it with `--intrusive`.
- It can only use the tools in the table. It cannot run programs or read your files.
- Text on the target's pages is treated as data, so a page that says "ignore your rules" has no effect on the limits above.

## Playbooks

| Playbook | Topic |
|---|---|
| `business-logic` | Prices, amounts, order of steps, races |
| `authz` | Who may see or change what |
| `auth` | Login, sessions, tokens |
| `injection` | SQL, commands, templates, files |
| `api` | REST, GraphQL, WebSocket |
| `servers` | Web and app servers, open services, TLS, DNS |
| `government` | Loaded first when the target is a public body |

`--playbooks api,servers` picks some of them. The files are in `ombh/prompts/playbooks/`.

## Defensive skills framework (200 skills, 20 domains)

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
