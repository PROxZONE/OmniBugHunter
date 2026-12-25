"""Commands around the scan: checks, government programs, scan history, vulnerability data and templates."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import compliance, history, intel
from .intel.advisories import Advisories
from .gov import programs as gov_programs
from .gov import templates as gov_templates
from .loadtest import DEFAULT_MAX_ERROR_RATE, DEFAULT_RAMP, DEFAULT_STAGE_SECONDS, LoadPlan, run_load
from .nuclei_import import ImportProblem, import_folder
from .scanner import catalog
from .scanner.base import check_catalog
from .scanner.signatures import bundled, user_templates
from .scope import ScopePolicy, ScopeViolation


def _dump(data: object) -> int:
    print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0


def _write_new(path: str, data: dict, force: bool) -> int:
    target = Path(path)
    if target.exists() and not force:
        print(f"{target} already exists; pass --force to replace it", file=sys.stderr)
        return 1
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"written: {target}")
    for step in data.get("_read_first", []):
        print(f"  {step}")
    return 0


# --- checks ------------------------------------------------------------------


def cmd_checks(args) -> int:
    if args.markdown:
        print(catalog.markdown(), end="")
        return 0
    rows = [r for r in check_catalog() if (not args.risk or r["risk"] == args.risk) and args.search.lower() in json.dumps(r).lower()]
    if args.json:
        return _dump(rows)
    for r in rows:
        needs = f"  [needs: {', '.join(r['needs'])}]" if r["needs"] else ""
        print(f"{r['name']:24} {r['risk']:10} {r['description']}{needs}")
    print(f"\n{len(rows)} checks. safe = always, active = with --active, intrusive = with --active --intrusive")
    print(f"{len(bundled())} bundled signatures, {len(user_templates())} imported templates")
    return 0


# --- government programs --------------------------------------------------------


def cmd_programs(args) -> int:
    if args.scope:
        kind = args.scope.strip().lower()
        if kind in gov_templates.KINDS:
            return _write_new(args.out, gov_templates.own_system_scope(kind), args.force)
        program = gov_programs.find_program(kind)
        if program is None:
            print(f"unknown program: {args.scope}. Run 'ombh programs' for the list, or use 'owner' / 'contract' for your own systems.", file=sys.stderr)
            return 2
        if not program.authorizes_testing or program.automated_tools == "forbidden":
            why = "only accepts reports; its policy does not clearly permit testing" if not program.authorizes_testing else "forbids automated scanning"
            print(f"{program.name} {why}: {program.policy_url}\nNo scope file was written.", file=sys.stderr)
            return 1
        return _write_new(args.out, gov_templates.program_scope(program), args.force)
    rows = gov_programs.search_programs(args.search, args.country, args.testing_only)
    if args.json:
        return _dump([r.to_dict() for r in rows])
    if args.id:
        program = gov_programs.find_program(args.id)
        if program is None:
            print(f"unknown program: {args.id}", file=sys.stderr)
            return 2
        print(f"{program.name} ({program.country})\n  policy:   {program.policy_url}\n  scope:    {program.scope}\n  report:   {program.report_to}\n  reward:   {program.reward}")
        print(f"  testing:  {'allowed inside the policy' if program.authorizes_testing else 'NOT clearly allowed, report only'}\n  scanners: {program.automated_tools.replace('_', ' ')}\n  {program.summary}")
        for rule in program.rules:
            print(f"  - {rule}")
        print(f"\nChecked {program.verified}. {gov_programs.how_checked()}")
        return 0
    for p in rows:
        use = "report only" if not p.authorizes_testing else "no scanners" if p.automated_tools == "forbidden" else "testing"
        print(f"{p.id:20} {use:12} {p.country:16} {p.name}")
    print(f"\n{len(rows)} programs. 'ombh programs NAME' shows the rules, 'ombh programs --scope NAME' writes a scope file.")
    print("Your own systems: 'ombh programs --scope owner' (or 'contract').")
    print(f"Note: {gov_programs.how_checked()}")
    return 0


# --- history --------------------------------------------------------------------


def cmd_history(args) -> int:
    book = history.History(args.db or None)
    if args.remove:
        try:
            book.remove(args.remove)
        except KeyError as exc:
            print(exc.args[0], file=sys.stderr)
            return 2
        print(f"removed scan {args.remove}")
        return 0
    rows = book.scans(args.engagement, args.limit)
    if args.json:
        return _dump(rows)
    if not rows:
        print(f"no scans saved yet in {book.path}")
        return 0
    print(f"{'scan':>5} {'finished (UTC)':20} {'crit':>5} {'high':>5} {'med':>5} {'low':>5} {'info':>5}  engagement / target")
    for r in rows:
        s = r["severity"]
        mode = "" if r["active"] else "  (safe mode)"
        print(f"{r['id']:>5} {r['finished_at'][:19].replace('T', ' '):20} {s['critical']:>5} {s['high']:>5} {s['medium']:>5} {s['low']:>5} {s['info']:>5}  {r['engagement']}  {r['target']}{mode}{'' if r['complete'] else '  (stopped early)'}")
    return 0


def cmd_diff(args) -> int:
    book = history.History(args.db or None)
    try:
        if len(args.scans) not in (0, 2):
            print("give two scan numbers, or none to compare the two newest scans", file=sys.stderr)
            return 2
        before, after = args.scans or book.last_two(args.engagement)
        result = history.compare(book.findings(before), book.findings(after), book.stats(after))
    except KeyError as exc:
        print(exc.args[0], file=sys.stderr)
        return 2
    if args.json:
        return _dump({"before": before, "after": after, **{k: [f.to_dict() for f in v] for k, v in result.items()}})
    titles = {"new": "NEW", "open": "STILL OPEN", "gone": "NO LONGER FOUND", "not_retested": "NOT TESTED AGAIN"}
    print(f"scan {before} compared with scan {after}")
    for key, title in titles.items():
        print(f"\n{title} ({len(result[key])})")
        for f in result[key]:
            print(f"  [{f.severity.upper():8}] {f.title}  {f.method} {f.url}" + (f"  ({f.parameter})" if f.parameter else ""))
    # Useful in CI: fail only when something new and serious appears.
    return 1 if args.fail_on_new and any(f.severity in ("critical", "high") for f in result["new"]) else 0


# --- vulnerability data -------------------------------------------------------------


def cmd_intel(args) -> int:
    if args.action == "update":
        if args.advisories or args.system or args.nvd:
            from .cli_code import update_advisories

            return update_advisories(args)
        try:
            done = intel.update()
        except OSError as exc:
            print(f"update failed, the bundled data stays in use: {exc}", file=sys.stderr)
            return 1
        for name, version in done.items():
            print(f"{name}: {version}")
        return 0
    if args.action == "search":
        rows = intel.search_kev(" ".join(args.text), limit=args.limit)
        if args.json:
            return _dump(rows)
        for r in rows:
            print(f"{r['cve']:16} {r['added']}  {r['vendor']} {r['product']}: {r['name']}{'  [ransomware]' if r['ransomware'] else ''}")
        print(f"\n{len(rows)} known exploited vulnerabilities")
        return 0
    with Advisories() as data:
        return _dump({**intel.status(), "advisories": data.status()})


# --- templates ------------------------------------------------------------------------


def cmd_templates(args) -> int:
    if args.action == "import":
        if not args.source:
            print("give the folder or file to import", file=sys.stderr)
            return 2
        try:
            result = import_folder(args.source, args.name)
        except ImportProblem as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(f"imported {len(result.signatures)} templates" + (f" into {result.path}" if result.path else ""))
        if result.skipped:
            print(f"left out {sum(result.skipped.values())}:")
            for reason, count in result.skipped.most_common(20):
                print(f"  {count:>6}  {reason}")
        return 0 if result.signatures else 1
    rows = user_templates()
    if args.json:
        return _dump(rows)
    for r in rows:
        print(f"{r['severity']:9} {r['id']}  {r['title']}")
    print(f"\n{len(rows)} templates in {intel.data_dir() / 'templates'}. They run with 'ombh scan --active'.")
    return 0


def cmd_compliance(args) -> int:
    from .store import FindingsStore

    findings = FindingsStore(args.findings).all()
    data = compliance.summary(findings)
    if args.json:
        return _dump(data)
    for title, key in (("OWASP Top 10:2025", "owasp"), ("OWASP API Security Top 10:2023", "owasp_api"), ("NIST SP 800-53 controls", "nist")):
        print(title)
        for name, count in data[key].items():
            print(f"  {count:>4}  {name}")
        print()
    exploited = [f for f in findings if "known-exploited" in f.tags]
    print(f"{len(exploited)} findings are in the CISA Known Exploited Vulnerabilities catalog")
    return 0


def _confirm_load(plan: LoadPlan, yes: bool) -> bool:
    peak = max(plan.ramp)
    total = len(plan.ramp) * plan.stage_seconds
    print(
        f"Capacity test: {plan.method} {plan.url}, up to {peak} simultaneous users for up to {total:g}s, "
        "stopping as soon as the server shows strain.",
        file=sys.stderr,
    )
    if yes:
        return True
    if not sys.stdin.isatty():
        print("No terminal to confirm at. Re-run with --yes, and only against a system you own or may test.", file=sys.stderr)
        return False
    answer = input("Only do this on a system you own or are authorized to test. Continue? [y/N] ").strip().lower()
    return answer in ("y", "yes")


def cmd_load(args) -> int:
    try:
        policy = ScopePolicy.load(args.scope)
    except (OSError, ValueError, ScopeViolation) as exc:
        print(f"cannot read the scope file {args.scope}: {exc}", file=sys.stderr)
        return 2
    url = args.url or (policy.targets[0] if policy.targets else "")
    if not url:
        print("no target: pass --url or put one in the scope file's targets", file=sys.stderr)
        return 2
    try:
        ramp = tuple(int(x) for x in args.ramp.split(",") if x.strip()) if args.ramp else DEFAULT_RAMP
    except ValueError:
        print("--ramp must be a comma list of numbers, e.g. 1,5,10,25", file=sys.stderr)
        return 2
    plan = LoadPlan(
        url=url, method=args.method.upper(), ramp=ramp, stage_seconds=args.stage_seconds,
        max_error_rate=args.max_error_rate, timeout=args.timeout, identity=args.identity,
    ).normalised()
    if not _confirm_load(plan, args.yes):
        print("cancelled.", file=sys.stderr)
        return 1
    log = (lambda m: None) if args.quiet else (lambda m: print(m, file=sys.stderr))
    try:
        result = run_load(policy, plan, log=log)
    except ScopeViolation as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.out:
        text = result.to_markdown() if args.out.endswith(".md") else json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"written: {args.out}")
    if args.json:
        return _dump(result.to_dict())
    print()
    print(result.to_markdown())
    return 0


def add_commands(sub) -> None:
    p = sub.add_parser("checks", help="list every check with its risk level")
    p.add_argument("--risk", choices=["safe", "active", "intrusive"], default="")
    p.add_argument("--search", "-s", default="")
    p.add_argument("--json", action="store_true")
    p.add_argument("--markdown", action="store_true", help="the table used in docs/CHECKS.md")
    p.set_defaults(func=cmd_checks)

    p = sub.add_parser("programs", help="official government disclosure programs, and scope files for them or for your own systems")
    p.add_argument("id", nargs="?", default="", help="show one program")
    p.add_argument("--search", "-s", default="")
    p.add_argument("--country", default="")
    p.add_argument("--testing-only", action="store_true", help="only programs whose policy permits testing")
    p.add_argument("--scope", default="", metavar="NAME", help="write a scope file for a program, or for 'owner' / 'contract'")
    p.add_argument("--out", default="scope.json", help="scope file to write (default: scope.json)")
    p.add_argument("--force", action="store_true", help="replace an existing scope file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_programs)

    p = sub.add_parser("history", help="list saved scans")
    p.add_argument("--engagement", default="")
    p.add_argument("--limit", type=int, default=30)
    p.add_argument("--remove", type=int, default=0, metavar="SCAN", help="delete one saved scan")
    p.add_argument("--db", default="", help="history file (default: ~/.ombh/history.sqlite3)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("diff", help="compare two saved scans: new, still open, no longer found")
    p.add_argument("scans", nargs="*", type=int, help="two scan numbers (default: the two newest)")
    p.add_argument("--engagement", default="")
    p.add_argument("--fail-on-new", action="store_true", help="exit 1 when a new critical or high finding appears")
    p.add_argument("--db", default="")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("intel", help="known exploited vulnerabilities (CISA KEV), vulnerable library data and published advisories")
    p.add_argument("action", nargs="?", choices=["status", "update", "search"], default="status")
    p.add_argument("text", nargs="*", help="search words: product, vendor or CVE number")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--advisories", nargs="?", const="all", default="", metavar="NAMES", help="for 'update': download the published advisories of PyPI, npm, Go, Maven, RubyGems, crates.io, Packagist, NuGet and GitHub Actions, or only of those named")
    p.add_argument("--system", action="store_true", help="for 'update': download the advisories of this Linux system, for 'ombh host' (Ubuntu: 1 GB)")
    p.add_argument("--nvd", default="", metavar="YEARS", help="for 'update': download products with problems from the National Vulnerability Database, for example 2024-2026")
    p.add_argument("--min-score", type=float, default=9.0, help="for --nvd: lowest CVSS score to keep (default: 9.0)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_intel)

    p = sub.add_parser("templates", help="list your own templates or import nuclei HTTP templates")
    p.add_argument("action", nargs="?", choices=["list", "import"], default="list")
    p.add_argument("source", nargs="?", default="", help="folder or file with nuclei templates")
    p.add_argument("--name", default="", help="name of the imported pack")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_templates)

    p = sub.add_parser("compliance", help="count findings by OWASP category and NIST SP 800-53 control")
    p.add_argument("--findings", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_compliance)

    p = sub.add_parser("load", help="capacity / load test a system you own or are contracted to test (not a DoS tool)")
    p.add_argument("--scope", required=True)
    p.add_argument("--url", default="", help="target URL (default: the first target in the scope file)")
    p.add_argument("--method", default="GET", help="GET or HEAD; a data-changing method needs the state_change permission")
    p.add_argument("--ramp", default="", help="comma list of simultaneous-user counts, e.g. 1,5,10,25 (default: 1,2,5,10,20,50)")
    p.add_argument("--stage-seconds", type=float, default=DEFAULT_STAGE_SECONDS, dest="stage_seconds", help="seconds per stage")
    p.add_argument("--max-error-rate", type=float, default=DEFAULT_MAX_ERROR_RATE, dest="max_error_rate", help="stop when this share of responses fail (default 0.10)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--identity", default="", help="a named identity from the scope file, to send its headers")
    p.add_argument("--out", default="", help="write the report to this file (.md or .json)")
    p.add_argument("--yes", action="store_true", help="skip the confirmation prompt (required when there is no terminal)")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_load)
