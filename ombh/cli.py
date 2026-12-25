"""Command-line interface for OmniBugHunter."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import cli_code
from . import payloads as payload_lib
from .init_cmd import InitRefused, init_engagement
from .skills_export import check_skills, export_skills
from . import resources as resources_lib
from .cli_more import add_commands
from .ai.providers import LLMError, ModelRouter, list_providers
from .ai.triage import triage_findings
from .evals import format_eval_summary, run_eval
from .history import History
from .lab.app import run_lab
from .reporting.report import render_hackerone, write_report
from .scanner.base import all_check_names
from .scanner.engine import load_recipe, run_scan
from .scope import ScopeGuard, ScopePolicy, ScopeViolation
from .store import FindingsStore
from .term import level, paint, shorten


def _log(quiet: bool):
    return (lambda m: None) if quiet else (lambda m: print(m, file=sys.stderr))


def _load_scope(path: str) -> ScopePolicy:
    try:
        return ScopePolicy.load(path)
    except FileNotFoundError:
        print(f"scope file not found: {path}", file=sys.stderr)
        raise SystemExit(2)


def _load_recipe(path: str) -> dict:
    try:
        return load_recipe(path)
    except (OSError, ValueError) as exc:
        # Going on without it would skip checks and still look like a full test.
        print(f"cannot read the recipe file {path}: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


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
    if getattr(args, "html", ""):
        write_report(result.findings, args.html, fmt="html", engagement=policy.engagement, stats=result.stats.to_dict(), scope_note=policy.authorization_note, target=policy.targets[0])
        print(f"html report written: {args.html}")
    if not getattr(args, "no_history", True):
        try:
            number = History().add(result.stats.to_dict(), result.findings)
            print(f"saved as scan {number} (see 'ombh history' and 'ombh diff')")
        except OSError as exc:
            print(f"warning: scan history not saved: {exc}", file=sys.stderr)


def _print_findings(findings) -> None:
    if not findings:
        print("no findings")
        return
    for f in findings:
        print(f"{level(f.severity)} {f.bug_class:40} {f.method} {f.url} param={shorten(f.parameter or '-', 40)} {paint(f'({f.confidence})', 'good' if f.confidence == 'confirmed' else 'dim')}")


def _print_coverage(stats) -> None:
    """Say what was tested and what was not, so a short list is never mistaken for a clean bill of health."""
    counts = f"{len(stats.checks_run)} checks, {stats.pages_crawled} pages, {stats.endpoints_found} endpoints, depth {stats.depth}"
    print(f"\ntested: {counts}{'' if stats.active else ', safe mode only (add --active for injection and access tests)'}")
    if stats.technologies:
        print("technologies: " + ", ".join(f"{k} {v}".strip() for k, v in sorted(stats.technologies.items())))
    for note in stats.limits.get("notes") or []:
        print(f"limit: {note}")
    if stats.checks_skipped:
        print(f"not run: {', '.join(f'{k} ({v})' for k, v in sorted(stats.checks_skipped.items()))}")
    if not stats.finished:
        print("the scan stopped early, so some checks did not finish")


def _names(text: str) -> list[str] | None:
    return [c.strip() for c in text.split(",") if c.strip()] or None


def cmd_providers(_args) -> int:
    print(f"{'provider':12} {'available':10} {'default model':42} env / note")
    for p in list_providers():
        env = ", ".join(p["env_keys"]) or "no key needed (local)"
        print(f"{p['provider']:12} {'yes' if p['available'] else 'no':10} {p['default_model']:42} {env}")
    print("\nModel syntax: provider:model (e.g. openai:gpt-4o-mini, anthropic:claude-sonnet-5-6, ollama:llama3.1, litellm:openrouter/auto)")
    return 0


def cmd_scan(args) -> int:
    policy = _load_scope(args.scope)
    recipe = _load_recipe(args.recipe)
    checks, skip = _names(args.checks), _names(args.skip)
    unknown = [c for c in [*(checks or []), *(skip or [])] if c not in all_check_names()]
    if unknown:
        print(f"unknown checks: {unknown}. Available: {all_check_names()}", file=sys.stderr)
        return 2
    if args.intrusive and not args.active:
        print("--intrusive also needs --active", file=sys.stderr)
        return 2
    code = cli_code.read_code(args, recipe)
    try:
        result = run_scan(
            policy, recipe=recipe, active=args.active, check_names=checks, out_path=args.out, trace_dir=args.trace_dir, log=_log(args.quiet),
            depth=args.depth, intrusive=args.intrusive, skip_checks=skip, append=args.append,
        )
    except ScopeViolation as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2
    cli_code.add_code_findings(result, code)
    _emit_outputs(args, result, policy)
    _print_findings(result.findings)
    _print_coverage(result.stats)
    for e in result.stats.errors:
        print(f"warning: {e}", file=sys.stderr)
    return 0


def cmd_hunt(args) -> int:
    policy = _load_scope(args.scope)
    recipe = _load_recipe(args.recipe)
    models = [m.strip() for m in args.model.split(",") if m.strip()] or None
    try:
        router = ModelRouter(models, max_tokens=args.max_tokens, cost_limit_usd=args.max_cost)
    except LLMError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    code = cli_code.read_code(args, recipe)
    try:
        result = run_scan(
            policy, recipe=recipe, active=args.active, out_path=args.out, trace_dir=args.trace_dir, log=_log(args.quiet),
            depth=args.depth, intrusive=args.intrusive and args.active, skip_checks=_names(args.skip), append=args.append,
        )
    except ScopeViolation as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2
    cli_code.add_code_findings(result, code)

    from .ai.agent import HunterAgent

    def approval(name: str, risk: str, tool_args: dict) -> bool:
        if args.yes_active:
            return True
        if not sys.stdin.isatty():
            print(f"[agent] denied {risk} tool {name} (non-interactive; pass --yes-active to approve)", file=sys.stderr)
            return False
        print(f"\n[agent approval] {risk} tool '{name}': {json.dumps(tool_args, ensure_ascii=False)[:500]}")
        return input("Allow this action? [y/N] ").strip().lower() in ("y", "yes")

    playbooks = _names(args.playbooks) or None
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
            tri = triage_findings(router, result.store.all(), log=_log(args.quiet), scope=policy)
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
    scope = _load_scope(args.scope) if args.scope else None
    try:
        router = ModelRouter(models, max_tokens=2048)
        tri = triage_findings(router, store.all(), log=_log(args.quiet), scope=scope)
    except LLMError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    store.path = Path(args.out or args.findings)
    store.save()
    passed = 0
    for f in tri.triaged:
        if f.ai_review:
            gate = f.ai_review.get("gate") or {}
            passed += 1 if gate.get("passed") else 0
            why = "" if gate.get("passed") else " gate=failed(" + ", ".join((gate.get("reasons") or {}).keys()) + ")"
            print(f"[{f.id}] {f.bug_class} true_positive={f.ai_review['is_true_positive']} sev={f.ai_review['severity']} conf={f.ai_review['confidence']} status={f.confidence}{why}")
    stats = store.cluster_stats()
    print(f"triaged {len(tri.triaged)} findings, {len(tri.errors)} errors, gate passed {passed}/{len(tri.triaged)}, cost=${tri.cost_usd:.4f}, clusters={stats['root_causes']} duplicates={stats['duplicates']}, saved: {store.path}")
    return 0


def cmd_init(args) -> int:
    try:
        res = init_engagement(args.dir, engagement=args.engagement or None, force=args.force)
    except InitRefused as exc:
        print(str(exc), file=sys.stderr)
        print("pass --force to overwrite the scaffold files; other files are never touched", file=sys.stderr)
        return 1
    print(f"initialized engagement in {res.root}")
    for d in res.dirs:
        print(f"  dir   {d}")
    for f in res.files:
        print(f"  file  {f}")
    if res.overwritten:
        print(f"overwritten: {', '.join(res.overwritten)}")
    print("scope.json is unauthorized by default (authorized=false, targets=[]).")
    print("next steps:")
    for step in res.next_steps:
        print(f"  {step}")
    return 0


def cmd_export_skills(args) -> int:
    names = [n.strip() for n in args.playbooks.split(",") if n.strip()] or None
    try:
        if args.check:
            problems = check_skills(args.out, names)
            if problems:
                for problem in problems:
                    print(problem, file=sys.stderr)
                return 1
            print(f"skills up to date: {args.out}")
            return 0
        written = export_skills(args.out, names)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    for path in written:
        print(f"written: {path}")
    return 0


def cmd_mcp(args) -> int:
    from .mcp_server import serve_stdio

    return serve_stdio(
        scope_path=args.scope or None,
        findings_path=args.findings or None,
        log_path=args.log or None,
        skills_dir=getattr(args, "skills_dir", "") or None,
    )


def cmd_doctor(args) -> int:
    from .doctor import format_doctor, run_doctor

    report = run_doctor(skills_dir=args.skills_dir or None, cwd=args.dir or None)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_doctor(report))
    return 0 if report["ok"] else 1


def cmd_skills_list(args) -> int:
    from .skills import load_skills, resolve_skills_dir

    root = resolve_skills_dir(args.skills_dir or None)
    corpus = load_skills(root)
    skills = corpus.skills
    if args.domain:
        wanted = args.domain.strip().lower()
        skills = [s for s in skills if s.domain.lower() == wanted or s.domain_slug == wanted]
    if args.severity:
        skills = [s for s in skills if s.severity == args.severity]
    if args.tag:
        skills = [s for s in skills if args.tag in s.tags]
    if args.search:
        needle = args.search.lower()
        skills = [
            s
            for s in skills
            if needle in s.id
            or needle in s.name.lower()
            or needle in s.description.lower()
            or any(needle in token for token in s.tags + s.triggers)
        ]
    if args.json:
        print(
            json.dumps(
                {
                    "root": str(root),
                    "total": len(corpus.skills),
                    "count": len(skills),
                    "errors": corpus.errors[:20],
                    "skills": [s.to_dict() for s in skills],
                },
                indent=2,
            )
        )
    else:
        for s in skills:
            print(f"{s.id:54} {s.severity:8} {s.domain:22} {s.name}")
        print(f"\n{len(skills)} of {len(corpus.skills)} skills in {root}")
    return 0


def cmd_skills_show(args) -> int:
    from .skills import load_skills, resolve_skills_dir

    root = resolve_skills_dir(args.skills_dir or None)
    corpus = load_skills(root)
    skill = corpus.by_id().get(args.id)
    if skill is None:
        print(f"skill not found: {args.id}", file=sys.stderr)
        matches = [s.id for s in corpus.skills if args.id.lower() in s.id.lower()][:5]
        if matches:
            print(f"did you mean: {', '.join(matches)}", file=sys.stderr)
        return 1
    if args.json:
        payload = skill.to_dict()
        payload["body"] = skill.body
        print(json.dumps(payload, indent=2))
    else:
        for key in ("id", "name", "domain", "severity", "version", "description", "cwe", "owasp", "tags", "triggers", "safe_testing"):
            value = getattr(skill, key)
            print(f"{key}: {', '.join(value) if isinstance(value, tuple) else value}")
        print()
        print(skill.body)
    return 0


def cmd_skills_route(args) -> int:
    from .skills import load_skills, resolve_skills_dir, route

    query = " ".join(args.query).strip()
    root = resolve_skills_dir(args.skills_dir or None)
    corpus = load_skills(root)
    hits = route(query, corpus.skills, top_k=args.top, domain=args.domain or None)
    if args.json:
        print(json.dumps({"query": query, "root": str(root), "hits": [h.to_dict() for h in hits]}, indent=2))
    elif not hits:
        print(f"no matching skills for: {query}")
    else:
        for i, hit in enumerate(hits, start=1):
            print(f"{i}. {hit.skill_id}  [{hit.domain}]  score={hit.score:.2f} confidence={hit.confidence:.2f}")
            print(f"   {hit.name}  matched: {', '.join(hit.matched[:6])}")
    return 0 if hits else 1


def cmd_skills_validate(args) -> int:
    from .skills import resolve_skills_dir, validate_directory

    root = resolve_skills_dir(args.skills_dir or None)
    report = validate_directory(root, strict=args.strict)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        stats = report.stats
        print(f"skills: {stats.get('skills', 0)} in {stats.get('domains', 0)} domains ({root})")
        for name, check in report.checks.items():
            print(f"  [{'PASS' if check.get('ok') else 'FAIL'}] {name}")
        if report.duplicate_clusters:
            print(f"duplicate clusters: {len(report.duplicate_clusters)}")
            for cluster in report.duplicate_clusters:
                print(f"  - {cluster['reason']} ({cluster['max_similarity']}): {', '.join(cluster['skills'])}")
        for err in report.errors:
            print(f"error: {err}")
        for warn in report.warnings:
            print(f"warning: {warn}")
        print("result:", "valid" if report.ok else f"invalid ({len(report.errors)} error(s))")
    return 0 if report.ok else 1


def cmd_skills_export(args) -> int:
    from .skills import (
        export_preview,
        export_skills,
        load_skills,
        parse_harnesses,
        resolve_skills_dir,
        validate_directory,
    )

    root = resolve_skills_dir(args.skills_dir or None)
    try:
        harnesses = parse_harnesses(args.harness)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    report = validate_directory(root)
    if not report.ok:
        print(f"skills failed validation ({len(report.errors)} error(s)); run 'ombh skills validate'", file=sys.stderr)
        for err in report.errors[:5]:
            print(f"  {err}", file=sys.stderr)
        return 1
    corpus = load_skills(root)
    ids = [i.strip() for i in args.ids.split(",") if i.strip()] or None
    out = Path(args.out).expanduser()
    try:
        if args.check:
            entries = export_preview(corpus.skills, harnesses, out, domain=args.domain or None, ids=ids)
            stale = [e for e in entries if e["status"] != "unchanged"]
            if args.json:
                print(
                    json.dumps(
                        {"check": True, "out": str(out), "up_to_date": not stale, "stale_count": len(stale), "entries": entries},
                        indent=2,
                    )
                )
            else:
                for entry in stale:
                    print(f"stale: {entry['path']} ({entry['status']})")
                print(f"skills up to date: {out}" if not stale else f"{len(stale)} file(s) differ from exported output")
            return 0 if not stale else 1
        result = export_skills(
            corpus.skills,
            harnesses,
            out,
            domain=args.domain or None,
            ids=ids,
            dry_run=args.dry_run,
            backup=not args.no_backup,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    elif args.dry_run:
        would = result.get("would_write", [])
        print(f"dry run: {len(would)} file(s) would be written under {out} for {result.get('skill_count', 0)} skill(s)")
        for rel in would:
            print(f"  would write: {rel}")
        for rel in result.get("unchanged", []):
            print(f"  unchanged: {rel}")
    else:
        written = result.get("written", [])
        print(f"exported {result.get('skill_count', 0)} skills for {', '.join(harnesses)} to {out}")
        print(
            f"written: {len(written)} unchanged: {len(result.get('unchanged', []))} "
            f"backup: {result.get('backup_id') or 'none'}"
        )
        for rel in written[:20]:
            print(f"  wrote: {rel}")
        if len(written) > 20:
            print(f"  ... and {len(written) - 20} more")
    return 0


def cmd_skills_rollback(args) -> int:
    from .skills import BackupStore

    root = Path(args.out).expanduser()
    store = BackupStore(root)
    if args.list:
        backups = store.list_backups()
        if args.json:
            print(json.dumps({"root": str(root), "backups": backups}, indent=2))
        elif not backups:
            print(f"no backups under {root}")
        else:
            for backup in backups:
                print(f"{backup['backup_id']}  {backup['created_at']}  {len(backup['files'])} file(s)")
        return 0
    chosen = args.backup or None
    try:
        restored = store.restore(chosen)
    except (FileNotFoundError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"root": str(root), "backup_id": chosen or "latest", "restored": restored}, indent=2))
    else:
        print(f"restored {len(restored)} file(s) under {root} from backup {chosen or 'latest'}")
        for rel in restored[:20]:
            print(f"  restored: {rel}")
    return 0


def cmd_skills_duplicates(args) -> int:
    from .skills import cluster_duplicates, load_skills, resolve_skills_dir

    root = resolve_skills_dir(args.skills_dir or None)
    corpus = load_skills(root)
    clusters = cluster_duplicates(corpus.skills, threshold=args.threshold)
    if args.json:
        print(json.dumps({"root": str(root), "threshold": args.threshold, "clusters": clusters}, indent=2))
    elif not clusters:
        print(f"no duplicate clusters (threshold {args.threshold})")
    else:
        for cluster in clusters:
            print(
                f"[{cluster['reason']}] similarity={cluster['max_similarity']} size={cluster['size']}: "
                f"{', '.join(cluster['skills'])}"
            )
    return 1 if (args.strict and clusters) else 0


def cmd_skills_init(args) -> int:
    from .skills import WorkspaceError, init_workspace

    try:
        result = init_workspace(
            args.dir,
            empty=args.empty,
            force=args.force,
            dry_run=args.dry_run,
            source=args.skills_dir or None,
        )
    except WorkspaceError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    elif args.dry_run:
        print(
            f"dry run: would initialize workspace in {result['root']} with {result['skill_count']} skill(s); "
            f"{result.get('would_write_count', 0)} file(s) to write"
        )
    else:
        print(f"initialized skills workspace in {result['root']}")
        print(f"  playbooks: {result['playbooks_dir']} ({result['skill_count']} skills)")
        print(
            f"  written: {len(result.get('written', []))} unchanged: {len(result.get('unchanged', []))} "
            f"backup: {result.get('backup_id') or 'none'}"
        )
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
        Path(args.out).write_text(content, encoding="utf-8")
        print(f"written: {args.out}")
        return 0
    extra = {}
    if args.scope:
        policy = _load_scope(args.scope)
        engagement = args.engagement or policy.engagement
        if args.format == "vdp":
            extra = {"program": policy.program, "contact": policy.contact}
        elif args.format in ("md", "html"):
            extra = {"scope_note": policy.authorization_note, "target": policy.targets[0] if policy.targets else ""}
    write_report(findings, args.out, fmt=args.format, engagement=engagement, **extra)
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
    if args.site == "shop":
        if args.safe or args.config:
            print("--safe and --config belong to --site agency and --site arena", file=sys.stderr)
            return 2
        run_lab(args.host, args.port)
        return 0
    from .lab import agency, arena

    site = agency if args.site == "agency" else arena
    if args.config:
        for path in site.write_config(args.config, args.host, args.port):
            print(f"written: {path}")
    (agency.run_agency if args.site == "agency" else arena.run_arena)(args.host, args.port, safe=args.safe)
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
        sp.add_argument("--code", default="", metavar="PATH", help="also read this source code folder: its addresses are tested live and its findings go into the same report")
        sp.add_argument("--active", action="store_true", help="enable active probes (injection, tampering, IDOR, race, ...)")
        sp.add_argument("--checks", default="", help="comma separated check subset: " + ", ".join(all_check_names()))
        sp.add_argument("--out", default="findings.json", help="findings JSON output path")
        sp.add_argument("--append", action="store_true", help="keep the findings that the --out file already has, for example of other checks or targets")
        sp.add_argument("--report", default="", help="write Markdown report to this path")
        sp.add_argument("--sarif", default="", help="write SARIF 2.1.0 output to this path")
        sp.add_argument("--trace-dir", default="", help="directory for JSONL traces (requests checks, prompts, tool calls)")
        sp.add_argument("--html", default="", help="write a one-file HTML report to this path")
        sp.add_argument("--depth", choices=["quick", "normal", "deep"], default="normal", help="quick: few requests; deep: also tests headers and parameter names, with more payloads")
        sp.add_argument("--intrusive", action="store_true", help="with --active: also run checks that write, upload or load the server; only for test systems or an agreed window")
        sp.add_argument("--skip", default="", help="comma separated checks to leave out")
        sp.add_argument("--no-history", action="store_true", help="do not save this scan in ~/.ombh/history.sqlite3")
        sp.add_argument("--quiet", action="store_true")

    p = sub.add_parser("scan", help="run deterministic checks against the in-scope target")
    add_scan_args(p)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("hunt", help="scan + autonomous LLM agent loop + AI triage")
    add_scan_args(p)
    p.add_argument("--model", default="", help="comma separated fallback chain, e.g. openai:gpt-4o-mini,anthropic:claude-sonnet-5-6")
    p.add_argument("--max-steps", type=int, default=10)
    p.add_argument("--max-cost", type=float, default=1.0, help="max USD to spend on model calls")
    p.add_argument("--max-tokens", type=int, default=2048, help="max output tokens per model call")
    p.add_argument("--yes-active", action="store_true", help="auto-approve active agent tools (run_check, mutating http_probe)")
    p.add_argument("--no-triage", action="store_true", help="skip AI triage of findings")
    p.add_argument("--objective", default="", help="custom hunting objective for the agent")
    p.add_argument("--playbooks", default="", help="comma separated playbooks (default: all that fit the target)")
    p.set_defaults(func=cmd_hunt)

    p = sub.add_parser("triage", help="AI triage of an existing findings JSON")
    p.add_argument("--findings", required=True)
    p.add_argument("--model", default="")
    p.add_argument("--out", default="", help="output findings JSON (default: overwrite input)")
    p.add_argument("--scope", default="", help="scope JSON; the validation gate requires findings to be in scope before marking them confirmed")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("init", help="scaffold an engagement directory (scope template, audit metadata, traces/findings/reports folders)")
    p.add_argument("--dir", default=".", help="engagement directory (default: current directory)")
    p.add_argument("--engagement", default="", help="engagement name (default: directory name)")
    p.add_argument("--force", action="store_true", help="overwrite existing scaffold files (other files are never touched)")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("export-skills", help="export playbooks as portable Agent Skills (SKILL.md) for Claude Code, Codex CLI, OpenCode and AntiGravity")
    p.add_argument("--out", required=True, help="output directory; writes <out>/ombh-<playbook>/SKILL.md")
    p.add_argument("--playbooks", default="", help="comma separated playbook names (default: all)")
    p.add_argument("--check", action="store_true", help="verify that --out matches the bundled playbooks without writing")
    p.set_defaults(func=cmd_export_skills)

    p = sub.add_parser("mcp", help="run the read-only MCP server over stdio (findings, triage, eval and defensive skills tools)")
    p.add_argument("--scope", default="", help="scope JSON used by scope_check (optional)")
    p.add_argument("--findings", default="", help="findings JSON used by the read tools (default: ./findings.json)")
    p.add_argument("--log", default="", help="JSONL invocation log (default: $OMBH_MCP_LOG or ~/.ombh/mcp-invocations.jsonl)")
    p.add_argument("--skills-dir", default="", help="skills corpus directory for skill tools (default: bundled playbooks)")
    p.set_defaults(func=cmd_mcp)

    p = sub.add_parser("report", help="render findings as md, html, json, sarif, h1 (HackerOne submission) or vdp (government disclosure report)")
    p.add_argument("--findings", required=True)
    p.add_argument("--format", choices=["md", "html", "json", "sarif", "h1", "vdp"], default="md")
    p.add_argument("--out", required=True)
    p.add_argument("--engagement", default="")
    p.add_argument("--scope", default="", help="scope file, for the permission note and (vdp) the program details")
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
    p.add_argument("--site", choices=["shop", "agency", "arena"], default="shop", help="shop: web shop with an API; agency: public-service portal; arena: famous named bugs, login, payment and AI flaws")
    p.add_argument("--safe", action="store_true", help="agency and arena: the same site with every flaw fixed, to look for false alarms")
    p.add_argument("--config", default="", metavar="DIR", help="agency and arena: write a matching scope.json and recipe.json to this folder")
    p.set_defaults(func=cmd_lab)

    add_commands(sub)
    cli_code.add_commands(sub)

    p = sub.add_parser("scope-check", help="check whether a URL is inside the scope file")
    p.add_argument("--scope", required=True)
    p.add_argument("--url", required=True)
    p.set_defaults(func=cmd_scope_check)

    p = sub.add_parser(
        "doctor",
        help="check environment health: Python, bundled skills, validation gate, zero-dependency core, MCP and workspace",
        epilog="examples:\n  ombh doctor\n  ombh doctor --json\n  ombh doctor --skills-dir ./my-skills",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--skills-dir", default="", help="skills directory to validate (default: OMBH_SKILLS_DIR, XDG config, bundled playbooks)")
    p.add_argument("--dir", default="", help="workspace directory to check for write access (default: current directory)")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.set_defaults(func=cmd_doctor)

    skills = sub.add_parser(
        "skills",
        help="manage the 200-skill defensive playbooks corpus (list, show, route, validate, export, init, rollback, duplicates)",
        epilog=(
            "examples:\n"
            "  ombh skills list --domain Auth --json\n"
            "  ombh skills show auth-jwt-validation\n"
            "  ombh skills route 'JWT algorithm confusion'\n"
            "  ombh skills validate --strict\n"
            "  ombh skills export --harness all --out ./project --dry-run\n"
            "  ombh skills init --dir ./my-skills\n"
            "  ombh skills rollback --out ./project --list"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    skills.add_argument("--skills-dir", default="", help="skills corpus directory (default: OMBH_SKILLS_DIR, XDG config, bundled playbooks)")
    sk = skills.add_subparsers(dest="skills_command", required=True)

    def _skills_dir(sp):
        sp.add_argument("--skills-dir", default=argparse.SUPPRESS, help="skills corpus directory (overrides the parent --skills-dir)")

    sp = sk.add_parser("list", help="list skills with optional domain, severity, tag or text filters")
    sp.add_argument("--domain", default="", help="domain name or slug, e.g. Auth or input-validation")
    sp.add_argument("--severity", choices=["critical", "high", "medium", "low", "info"])
    sp.add_argument("--tag", default="", help="exact tag filter")
    sp.add_argument("--search", default="", help="substring search in id, name, description, tags and triggers")
    sp.add_argument("--json", action="store_true", help="emit JSON")
    _skills_dir(sp)
    sp.set_defaults(func=cmd_skills_list)

    sp = sk.add_parser("show", help="show one skill's front matter and structured guidance")
    sp.add_argument("id", help="skill id, e.g. auth-jwt-validation")
    sp.add_argument("--json", action="store_true", help="emit JSON")
    _skills_dir(sp)
    sp.set_defaults(func=cmd_skills_show)

    sp = sk.add_parser(
        "route",
        help="route a free-text security query to the best matching skills",
        epilog="examples:\n  ombh skills route session fixation\n  ombh skills route 'public s3 bucket' --top 5 --json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp.add_argument("query", nargs="+", help="free-text query")
    sp.add_argument("--top", type=int, default=3, help="number of matches (default: 3)")
    sp.add_argument("--domain", default="", help="restrict routing to one domain")
    sp.add_argument("--json", action="store_true", help="emit JSON")
    _skills_dir(sp)
    sp.set_defaults(func=cmd_skills_route)

    sp = sk.add_parser("validate", help="run the schema, structure, duplicate, manifest, dependency and safety validation gate")
    sp.add_argument("--strict", action="store_true", help="treat duplicate warnings as errors")
    sp.add_argument("--json", action="store_true", help="emit JSON")
    _skills_dir(sp)
    sp.set_defaults(func=cmd_skills_validate)

    sp = sk.add_parser(
        "export",
        help="export validated skills for Claude Code, Codex, OpenCode, Hermes or AntiGravity",
        epilog=(
            "examples:\n"
            "  ombh skills export --harness claude --out . --dry-run\n"
            "  ombh skills export --harness all --out ./project\n"
            "  ombh skills export --harness hermes --out ~ --domain AiSecurity\n"
            "  ombh skills export --harness codex --out ./project --check"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sp.add_argument("--harness", required=True, help="comma separated: claude, codex, opencode, hermes, antigravity or all")
    sp.add_argument("--out", required=True, help="target project root (or home directory for user-scope harness installs)")
    sp.add_argument("--domain", default="", help="only export one domain")
    sp.add_argument("--ids", default="", help="comma separated skill ids to export")
    sp.add_argument("--dry-run", action="store_true", help="show files that would be written without writing them")
    sp.add_argument("--check", action="store_true", help="exit 1 if exported files differ from --out without writing")
    sp.add_argument("--no-backup", action="store_true", help="skip timestamped backups before overwriting files")
    sp.add_argument("--json", action="store_true", help="emit JSON")
    _skills_dir(sp)
    sp.set_defaults(func=cmd_skills_export)

    sp = sk.add_parser("rollback", help="list timestamped export backups or restore one")
    sp.add_argument("--out", required=True, help="target root that contains .ombh-backups")
    sp.add_argument("--backup", default="", help="backup id (default: latest)")
    sp.add_argument("--list", action="store_true", help="list available backups")
    sp.add_argument("--json", action="store_true", help="emit JSON")
    sp.set_defaults(func=cmd_skills_rollback)

    sp = sk.add_parser("duplicates", help="cluster near-duplicate skills")
    sp.add_argument("--threshold", type=float, default=0.82, help="Jaccard similarity threshold (default: 0.82)")
    sp.add_argument("--strict", action="store_true", help="exit 1 when any cluster is found")
    sp.add_argument("--json", action="store_true", help="emit JSON")
    _skills_dir(sp)
    sp.set_defaults(func=cmd_skills_duplicates)

    sp = sk.add_parser("init", help="initialize a skills authoring workspace (20 domain folders, optional bundled skills, manifest)")
    sp.add_argument("--dir", required=True, help="workspace directory to create")
    sp.add_argument("--empty", action="store_true", help="create empty domain folders only (no bundled skills)")
    sp.add_argument("--force", action="store_true", help="overwrite existing skills after a timestamped backup")
    sp.add_argument("--dry-run", action="store_true", help="preview without writing")
    sp.add_argument("--json", action="store_true", help="emit JSON")
    sp.add_argument("--skills-dir", default="", help="source skills corpus for copying (default: bundled playbooks)")
    sp.set_defaults(func=cmd_skills_init)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 0
    except ScopeViolation as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
