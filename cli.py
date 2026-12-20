"""Command-line interface for OmniBugHunter."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .ai.prompts import (
    SUPPORTED_EXPORT_TARGETS,
    export_skills,
    generate_catalog_markdown,
    get_skill,
    list_skills,
    route_skills,
    validate_skills,
)
from .ai.providers import LLMError, ModelRouter, list_providers
from .ai.triage import triage_findings
from .evals import format_eval_summary, run_eval
from .lab.app import run_lab
from .reporting.report import render_hackerone, write_report
from .scanner.base import all_check_names
from .scanner.engine import load_recipe, run_scan
from .scope import ScopeGuard, ScopePolicy, ScopeViolation
from .store import FindingsStore


def _log(quiet: bool):
    return (lambda m: None) if quiet else (lambda m: print(m, file=sys.stderr))


def _load_scope(path: str) -> ScopePolicy:
    try:
        return ScopePolicy.load(path)
    except FileNotFoundError:
        print(f"scope file not found: {path}", file=sys.stderr)
        raise SystemExit(2)


def _emit_outputs(args, result, policy: ScopePolicy) -> None:
    out_json = args.out or "findings.json"
    result.store.path = Path(out_json)
    result.store.save()
    print(f"findings saved: {out_json} ({len(result.findings)} findings, {result.stats.requests_made} requests, {result.stats.elapsed_ms / 1000:.1f}s)")
    if getattr(args, "report", ""):
        write_report(
            result.findings,
            args.report,
            fmt="md",
            engagement=policy.engagement,
            stats=result.stats.to_dict(),
            scope_note=policy.authorization_note,
            target=policy.targets[0],
        )
        print(f"report written: {args.report}")
    if getattr(args, "sarif", ""):
        write_report(result.findings, args.sarif, fmt="sarif")
        print(f"sarif written: {args.sarif}")


def _print_findings(findings) -> None:
    if not findings:
        print("no findings")
        return
    for f in findings:
        print(f"[{f.severity.upper():8}] {f.bug_class:40} {f.method} {f.url} param={f.parameter or '-'} ({f.confidence})")


def cmd_providers(_args) -> int:
    print(f"{'provider':12} {'available':10} {'default model':42} env / note")
    for p in list_providers():
        env = ", ".join(p["env_keys"]) or "no key needed (local)"
        print(f"{p['provider']:12} {'yes' if p['available'] else 'no':10} {p['default_model']:42} {env}")
    print("\nModel syntax: provider:model (e.g. openai:gpt-4o-mini, anthropic:claude-sonnet-4-5, ollama:llama3.1, litellm:openrouter/auto)")
    return 0


def cmd_scan(args) -> int:
    policy = _load_scope(args.scope)
    recipe = load_recipe(args.recipe)
    checks = [c.strip() for c in args.checks.split(",") if c.strip()] or None
    if checks:
        unknown = [c for c in checks if c not in all_check_names()]
        if unknown:
            print(f"unknown checks: {unknown}. Available: {all_check_names()}", file=sys.stderr)
            return 2
    try:
        result = run_scan(policy, recipe=recipe, active=args.active, check_names=checks, out_path=args.out, trace_dir=args.trace_dir, log=_log(args.quiet))
    except ScopeViolation as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2
    _emit_outputs(args, result, policy)
    _print_findings(result.findings)
    for e in result.stats.errors:
        print(f"warning: {e}", file=sys.stderr)
    return 0


def cmd_hunt(args) -> int:
    policy = _load_scope(args.scope)
    recipe = load_recipe(args.recipe)
    models = [m.strip() for m in args.model.split(",") if m.strip()] or None
    try:
        router = ModelRouter(models, max_tokens=args.max_tokens, cost_limit_usd=args.max_cost)
    except LLMError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        result = run_scan(policy, recipe=recipe, active=args.active, out_path=args.out, trace_dir=args.trace_dir, log=_log(args.quiet))
    except ScopeViolation as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2

    from .ai.agent import HunterAgent

    def approval(name: str, risk: str, tool_args: dict) -> bool:
        if args.yes_active:
            return True
        if not sys.stdin.isatty():
            print(f"[agent] denied {risk} tool {name} (non-interactive; pass --yes-active to approve)", file=sys.stderr)
            return False
        print(f"\n[agent approval] {risk} tool '{name}': {json.dumps(tool_args, ensure_ascii=False)[:500]}")
        return input("Allow this action? [y/N] ").strip().lower() in ("y", "yes")

    playbooks = [p.strip() for p in args.playbooks.split(",") if p.strip()]
    agent = HunterAgent(
        router,
        result.ctx,
        result.store,
        max_steps=args.max_steps,
        max_cost_usd=args.max_cost,
        approval_fn=approval,
        objective=args.objective or None,
        playbooks=playbooks,
        trace_dir=args.trace_dir,
        log=_log(args.quiet),
    )
    run = agent.run()
    print(f"\nagent: model={run.model} steps={run.steps} stop={run.stop_reason} findings_added={run.findings_added} cost=${run.cost_usd:.4f} tokens={run.prompt_tokens}+{run.completion_tokens}")
    if run.summary:
        print(f"summary: {run.summary[:1500]}")
    if run.untested:
        print("untested: " + "; ".join(run.untested))
    if run.trace_path:
        print(f"trace: {run.trace_path}")
    if not args.no_triage:
        try:
            tri = triage_findings(router, result.store.all(), log=_log(args.quiet))
            print(f"triage: {len(tri.triaged)} findings reviewed, {len(tri.errors)} errors, model={tri.model}, total_cost=${tri.cost_usd:.4f}")
        except LLMError as exc:
            print(f"triage skipped: {exc}", file=sys.stderr)
    result.store.path = Path(args.out or "findings.json")
    result.store.save()
    _emit_outputs(args, type(result)(stats=result.stats, findings=result.store.all(), discovery=result.discovery, store=result.store, ctx=result.ctx), policy)
    _print_findings(result.store.all())
    return 0


def cmd_triage(args) -> int:
    store = FindingsStore(args.findings)
    if not len(store):
        print("no findings to triage", file=sys.stderr)
        return 2
    models = [m.strip() for m in args.model.split(",") if m.strip()] or None
    try:
        router = ModelRouter(models, max_tokens=900)
        tri = triage_findings(router, store.all(), log=_log(args.quiet))
    except LLMError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    store.path = Path(args.out or args.findings)
    store.save()
    for f in tri.triaged:
        if f.ai_review:
            print(f"[{f.id}] {f.bug_class} true_positive={f.ai_review['is_true_positive']} sev={f.ai_review['severity']} conf={f.ai_review['confidence']}")
    print(f"triaged {len(tri.triaged)} findings, {len(tri.errors)} errors, cost=${tri.cost_usd:.4f}, saved: {store.path}")
    return 0


def cmd_report(args) -> int:
    store = FindingsStore(args.findings)
    findings = store.all()
    engagement = args.engagement or Path(args.findings).stem
    if args.format == "h1":
        if len(findings) != 1:
            print(f"h1 format needs exactly one finding (file has {len(findings)})", file=sys.stderr)
            return 2
        content = render_hackerone(findings[0])
        Path(args.out).write_text(content)
        print(f"written: {args.out}")
        return 0
    write_report(findings, args.out, fmt=args.format, engagement=engagement)
    print(f"written: {args.out} ({len(findings)} findings, format={args.format})")
    return 0


def cmd_eval(args) -> int:
    models = [m.strip() for m in args.llm.split(",") if m.strip()] or None
    checks = [c.strip() for c in args.checks.split(",") if c.strip()] or None
    try:
        report = run_eval(active=not args.safe_only, checks=checks, llm_models=models, log=_log(args.quiet), out_path=args.out or None)
    except LLMError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(format_eval_summary(report))
    if args.out:
        print(f"report written: {args.out}")
    s = report["scanner"]
    return 0 if (s["false_negatives"] == 0 and s["controls_passed"] and s["precision"] >= 0.95) else 1


def cmd_lab(args) -> int:
    run_lab(args.host, args.port)
    return 0


def cmd_scope_check(args) -> int:
    policy = _load_scope(args.scope)
    try:
        guard = ScopeGuard(policy, active=False)
        guard.check(args.url)
    except (ScopeViolation, ValueError) as exc:
        print(f"DENIED: {exc}")
        return 1
    print(f"ALLOWED: {args.url}")
    return 0


def cmd_init(args) -> int:
    target = Path(args.dir)
    target.mkdir(parents=True, exist_ok=True)
    scope_file = target / "scope.json"
    journal_file = target / "journal.md"
    for existing in (scope_file, journal_file):
        if existing.exists() and not args.force:
            print(f"refusing to overwrite existing file: {existing} (pass --force to overwrite)", file=sys.stderr)
            return 2
    for sub in ("traces", "findings", "reports", "backups"):
        (target / sub).mkdir(parents=True, exist_ok=True)
    scope_template = {
        "engagement": target.name,
        "authorized": False,
        "authorization_note": "",
        "targets": [],
        "exclude": ["/api/account/delete"],
        "max_rps": 5,
        "max_requests": 1000,
        "timeout": 8,
        "allow_local": False,
        "identities": {},
        "tokens": [],
    }
    scope_file.write_text(json.dumps(scope_template, indent=2) + "\n", encoding="utf-8")
    journal_file.write_text(
        f"# Engagement Journal — {target.name}\n\n"
        "- Status: draft (authorization pending)\n"
        "- Scope file: `scope.json` (`authorized` defaults to `false`)\n"
        "- Record only redacted observations and untested surfaces.\n",
        encoding="utf-8",
    )
    print(f"initialized engagement workspace: {target}")
    return 0


def cmd_doctor(args) -> int:
    checks: list[tuple[str, bool, str]] = []
    py_ok = sys.version_info >= (3, 10)
    checks.append(("python_version", py_ok, f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"))
    val = validate_skills()
    checks.append(("skills_valid", val["ok"], f"{val['count']} skills, {len(val['errors'])} errors"))
    out_dir = Path(args.out_dir)
    writable = False
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        probe = out_dir / ".ombh-doctor-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        writable = True
    except OSError as exc:
        checks.append(("writable_dir", False, str(exc)))
    else:
        checks.append(("writable_dir", writable, str(out_dir)))
    if args.scope:
        try:
            policy = ScopePolicy.load(args.scope)
            ScopeGuard(policy, active=False)
            checks.append(("scope_file", True, f"engagement={policy.engagement} targets={len(policy.targets)}"))
        except Exception as exc:
            checks.append(("scope_file", False, str(exc)))
    avail = [p["provider"] for p in list_providers() if p["available"]]
    checks.append(("llm_providers", True, ", ".join(avail) or "none"))
    all_ok = all(ok for _, ok, _ in checks)
    for name, ok, detail in checks:
        print(f"[{'OK' if ok else 'FAIL'}] {name}: {detail}")
    return 0 if all_ok else 1


def cmd_skills(args) -> int:
    action = args.skills_command
    if action == "list":
        items = list_skills(domain=args.domain or None, tag=args.tag or None)
        for s in items:
            print(f"{s.domain:12} {s.name:34} {s.description}")
        print(f"\nTotal: {len(items)} skill(s)")
        return 0
    if action == "show":
        try:
            s = get_skill(args.name)
        except FileNotFoundError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(s.to_markdown())
        return 0
    if action == "route":
        items = route_skills(args.query, limit=args.limit)
        for s in items:
            print(f"{s.domain:12} {s.name:34} {s.description}")
        return 0
    if action == "validate":
        res = validate_skills()
        print(f"Skills: {res['count']} across {len(res['domains'])} domains | ok={res['ok']} | errors={len(res['errors'])}")
        for err in res["errors"][:50]:
            print(f"ERROR: {err}", file=sys.stderr)
        return 0 if res["ok"] else 1
    if action == "export":
        res = export_skills(args.out, target=args.target)
        print(f"Exported {res['skills']} skills for targets={res['targets']} ({res['files_written']} SKILL.md files) -> {res['out']}")
        return 0
    if action == "catalog":
        md = generate_catalog_markdown()
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md, encoding="utf-8")
        print(f"Catalog written: {out}")
        return 0
    return 2


def cmd_mcp(_args) -> int:
    from .mcp import serve_stdio

    return serve_stdio()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ombh", description="OmniBugHunter — model-agnostic autonomous bug-hunting engine for authorized testing.")
    parser.add_argument("--version", action="version", version=f"omnibughunter {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("providers", help="list supported LLM providers and whether their key is configured")
    p.set_defaults(func=cmd_providers)

    def add_scan_args(sp):
        sp.add_argument("--scope", required=True, help="scope JSON (targets, authorization, identities, limits)")
        sp.add_argument("--recipe", default="", help="recipe JSON (business flows, IDOR pairs, auth config)")
        sp.add_argument("--active", action="store_true", help="enable active probes (injection, tampering, IDOR, race, ...)")
        sp.add_argument("--checks", default="", help="comma separated check subset: " + ", ".join(all_check_names()))
        sp.add_argument("--out", default="findings.json", help="findings JSON output path")
        sp.add_argument("--report", default="", help="write Markdown report to this path")
        sp.add_argument("--sarif", default="", help="write SARIF 2.1.0 output to this path")
        sp.add_argument("--trace-dir", default="", help="directory for JSONL traces (requests checks, prompts, tool calls)")
        sp.add_argument("--quiet", action="store_true")

    p = sub.add_parser("scan", help="run deterministic checks against the in-scope target")
    add_scan_args(p)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("hunt", help="scan + autonomous LLM agent loop + AI triage")
    add_scan_args(p)
    p.add_argument("--model", default="", help="comma separated fallback chain, e.g. openai:gpt-4o-mini,anthropic:claude-sonnet-4-5")
    p.add_argument("--max-steps", type=int, default=10)
    p.add_argument("--max-cost", type=float, default=1.0, help="max USD to spend on model calls")
    p.add_argument("--max-tokens", type=int, default=2048, help="max output tokens per model call")
    p.add_argument("--yes-active", action="store_true", help="auto-approve active agent tools (run_check, mutating http_probe)")
    p.add_argument("--no-triage", action="store_true", help="skip AI triage of findings")
    p.add_argument("--objective", default="", help="custom hunting objective for the agent")
    p.add_argument("--playbooks", default="business-logic,authz,injection,auth", help="comma separated playbooks")
    p.set_defaults(func=cmd_hunt)

    p = sub.add_parser("triage", help="AI triage of an existing findings JSON")
    p.add_argument("--findings", required=True)
    p.add_argument("--model", default="")
    p.add_argument("--out", default="", help="output findings JSON (default: overwrite input)")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("report", help="render findings as md, json, sarif or h1 (HackerOne submission)")
    p.add_argument("--findings", required=True)
    p.add_argument("--format", choices=["md", "json", "sarif", "h1"], default="md")
    p.add_argument("--out", required=True)
    p.add_argument("--engagement", default="")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("eval", help="run the golden eval set against the local OmniLab fixture")
    p.add_argument("--llm", default="", help="optional comma separated models for AI triage eval")
    p.add_argument("--checks", default="")
    p.add_argument("--safe-only", action="store_true")
    p.add_argument("--out", default="", help="write JSON report")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_eval)

    p = sub.add_parser("lab", help="run the deliberately vulnerable OmniLab fixture on 127.0.0.1")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.set_defaults(func=cmd_lab)

    p = sub.add_parser("scope-check", help="check whether a URL is inside the scope file")
    p.add_argument("--scope", required=True)
    p.add_argument("--url", required=True)
    p.set_defaults(func=cmd_scope_check)

    p = sub.add_parser("init", help="scaffold an authorized engagement workspace with safe defaults")
    p.add_argument("dir", help="directory to initialize")
    p.add_argument("--force", action="store_true", help="overwrite existing scope.json and journal.md")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("doctor", help="run local environment, skills, and scope diagnostics")
    p.add_argument("--scope", default="", help="optional scope JSON to validate")
    p.add_argument("--out-dir", default="runs", help="directory to test for write access")
    p.set_defaults(func=cmd_doctor)

    sp = sub.add_parser("skills", help="list, inspect, route, validate, or export defensive AppSec skills")
    ssub = sp.add_subparsers(dest="skills_command", required=True)
    p_ls = ssub.add_parser("list", help="list skills")
    p_ls.add_argument("--domain", default="")
    p_ls.add_argument("--tag", default="")
    p_sh = ssub.add_parser("show", help="print a skill")
    p_sh.add_argument("name")
    p_rt = ssub.add_parser("route", help="recommend matching skills for a topic")
    p_rt.add_argument("query")
    p_rt.add_argument("--limit", type=int, default=5)
    ssub.add_parser("validate", help="validate frontmatter and required sections across all skills")
    p_ex = ssub.add_parser("export", help="export SKILL.md bundles for agent harnesses")
    p_ex.add_argument("--target", choices=["all", *SUPPORTED_EXPORT_TARGETS], default="all")
    p_ex.add_argument("--out", required=True)
    p_cat = ssub.add_parser("catalog", help="write searchable markdown catalog")
    p_cat.add_argument("--out", default="docs/skills.md")
    sp.set_defaults(func=cmd_skills)

    p = sub.add_parser("mcp", help="run read-only stdio MCP server exposing safe tools only")
    p.set_defaults(func=cmd_mcp)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except ScopeViolation as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
