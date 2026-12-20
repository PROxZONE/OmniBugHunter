"""Command-line interface for OmniBugHunter."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import payloads as payload_lib
from . import resources as resources_lib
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


def cmd_payloads(args) -> int:
    ext_dir = Path(args.source).expanduser() if args.source else payload_lib.default_external_dir()
    if args.source and not payload_lib.is_patr_root(ext_dir):
        print(f"not a PayloadsAllTheThings checkout: {args.source}", file=sys.stderr)
        return 2
    if args.category:
        try:
            items = payload_lib.get_payloads(args.category, limit=args.limit or None, external_dir=ext_dir)
        except KeyError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps({"category": args.category, "count": len(items), "payloads": items}, indent=2))
        else:
            for item in items:
                print(item)
        return 0
    if args.search:
        hits = payload_lib.search(args.search, external_dir=ext_dir)
        if args.json:
            print(json.dumps({"query": args.search, "hits": hits}, indent=2))
        else:
            for key, items in hits.items():
                print(f"== {key} ({len(items)})")
                for item in items:
                    print(item)
            if not hits:
                print("no payloads match")
        return 0
    stats = payload_lib.corpus_stats(ext_dir)
    if args.json:
        print(json.dumps({"external_dir": str(ext_dir) if ext_dir else None, "categories": stats}, indent=2))
        return 0
    print(f"external corpus: {ext_dir if ext_dir else 'not found (set OMBH_PAYLOADS_DIR or pass --source)'}")
    print(f"{'category':18} {'bundled':>8} {'external':>9} {'total':>7}  title")
    for key, st in stats.items():
        cat = payload_lib.category(key)
        print(f"{key:18} {st['bundled']:>8} {st['external']:>9} {st['total']:>7}  {cat.title if cat else ''}")
    print(f"\ntotal payloads: {sum(int(st['total']) for st in stats.values())} in {len(stats)} categories "
          f"• source: {payload_lib.PATR_URL}")
    return 0


def cmd_resources(args) -> int:
    if args.area and args.area not in resources_lib.AREA_GUIDE:
        print(f"unknown area: {args.area}. Available: {', '.join(resources_lib.areas())}", file=sys.stderr)
        return 2
    hits = resources_lib.search_resources(args.search, args.area, args.category)
    if args.json:
        payload: dict[str, object] = {
            "source": resources_lib.AWESOME_HACKING_URL,
            "count": len(hits),
            "resources": [r.as_dict() for r in hits],
        }
        if args.guide:
            payload["areas"] = resources_lib.AREA_GUIDE
        print(json.dumps(payload, indent=2))
        return 0
    if args.guide and not (args.search or args.area or args.category):
        print(f"OmniBugHunter areas mapped from {resources_lib.AWESOME_HACKING_URL}\n")
        for area, guide in resources_lib.AREA_GUIDE.items():
            names = [r.name for r in resources_lib.RESOURCES if area in r.areas]
            print(f"{area:12} {len(names):>2} lists  {guide}")
        print(f"\ntotal: {len(resources_lib.RESOURCES)} lists in {len(resources_lib.categories())} categories")
        return 0
    if not hits:
        print("no resources match")
        return 0
    width = max(len(r.name) for r in hits)
    for r in hits:
        print(f"{r.name:<{width}}  [{r.category}]  {r.url}")
        print(f"{' ' * (width + 2)}{r.description}  (areas: {', '.join(r.areas)})")
    print(f"\n{len(hits)} of {len(resources_lib.RESOURCES)} lists • source: {resources_lib.AWESOME_HACKING_URL}")
    return 0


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

    p = sub.add_parser("payloads", help="list or search the payload library (bundled from PayloadsAllTheThings + optional local clone)")
    p.add_argument("--category", "-c", default="", help="payload category, e.g. sqli.error, ssti, ldap")
    p.add_argument("--search", "-s", default="", help="substring search across all payload categories")
    p.add_argument("--limit", type=int, default=0, help="max payloads to print for --category (0 = all)")
    p.add_argument("--source", default="", help="path to a local PayloadsAllTheThings checkout (default: auto-detect / OMBH_PAYLOADS_DIR)")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.set_defaults(func=cmd_payloads)

    p = sub.add_parser("resources", help="browse the security resource catalog from Awesome-Hacking mapped to check areas")
    p.add_argument("--search", "-s", default="", help="filter by keyword in name, description, category, area or URL")
    p.add_argument("--area", default="", help="filter by OmniBugHunter area: " + ", ".join(resources_lib.areas()))
    p.add_argument("--category", "-c", default="", help="filter by category: " + ", ".join(resources_lib.categories()))
    p.add_argument("--guide", action="store_true", help="show how each area maps to OmniBugHunter checks")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.set_defaults(func=cmd_resources)

    p = sub.add_parser("lab", help="run the deliberately vulnerable OmniLab fixture on 127.0.0.1")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.set_defaults(func=cmd_lab)

    p = sub.add_parser("scope-check", help="check whether a URL is inside the scope file")
    p.add_argument("--scope", required=True)
    p.add_argument("--url", required=True)
    p.set_defaults(func=cmd_scope_check)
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
