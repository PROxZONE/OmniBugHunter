"""Commands that look at files and at this computer instead of a web address: code, host, bugs."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from .cli_more import _dump
from .code import CodeResult, live_targets, scan_code
from .intel.advisories import CPE, LANGUAGES
from .models import SEVERITY_ORDER, Finding
from .reporting.report import severity_counts, write_report
from .store import FindingsStore
from .term import level, paint, shorten, width


def _log(quiet: bool):
    return (lambda m: None) if quiet else (lambda m: print(m, file=sys.stderr))


def _write(args, findings: list[Finding], stats: dict[str, Any], name: str, note: str) -> None:
    """Save the findings in every format that was asked for."""
    if args.out:
        store = FindingsStore()
        store.extend(findings)
        store.path = Path(args.out)
        store.save()
        print(f"findings saved: {args.out} ({len(findings)} findings)")
    for path, fmt in ((args.report, "md"), (args.html, "html"), (args.sarif, "sarif")):
        if path:
            extra = {} if fmt == "sarif" else {"engagement": name, "stats": stats, "scope_note": note, "target": stats.get("target", "")}
            write_report(findings, path, fmt=fmt, **extra)
            print(f"{fmt} report written: {path}")


def _show(findings: list[Finding], limit: int) -> None:
    for f in findings[:limit]:
        lines = str((f.evidence or [{}])[0].get("notes", "")).split("\n")
        text = lines[-1 if f.method == "CODE" else 0].strip()  # code: the last step of the path. Packages: the worst problem
        print(f"{level(f.severity)} {f.url.replace('#L', ':')}  {paint(f.title, 'bold')} {paint(f'({f.confidence})', 'dim')}")
        if text:
            print(f"           {paint(shorten(text, max(40, width() - 12)), 'dim')}")
    if len(findings) > limit:
        print(f"... and {len(findings) - limit} more (see the report, or use --max {len(findings)})")
    counts = severity_counts(findings)
    print("\n" + (", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no findings"))


def _exit_code(args, findings: list[Finding]) -> int:
    if not args.fail_on:
        return 0
    limit = SEVERITY_ORDER.index(args.fail_on)
    return 1 if any(SEVERITY_ORDER.index(f.severity) >= limit for f in findings) else 0


def _enough(args, findings: list[Finding]) -> list[Finding]:
    limit = SEVERITY_ORDER.index(args.min_severity)
    return [f for f in findings if SEVERITY_ORDER.index(f.severity) >= limit and (not args.sure or f.confidence != "heuristic")]


def cmd_code(args) -> int:
    if not Path(args.path).exists():
        print(f"no such file or folder: {args.path}", file=sys.stderr)
        return 2
    result = scan_code(args.path, tests=args.tests, workers=args.workers or None, log=_log(args.quiet))
    findings = _enough(args, result.findings)
    stats = result.stats(str(args.path))
    if args.json:
        _dump({"stats": stats, "findings": [f.to_dict() for f in findings]})
        return _exit_code(args, findings)
    _show(findings, args.max)
    _write(args, findings, stats, args.name or Path(args.path).resolve().name, "source code review; nothing was run")
    if args.recipe_out:
        import json

        targets = live_targets(result.routes)
        Path(args.recipe_out).write_text(json.dumps(targets, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"recipe with {len(targets['code_endpoints'])} addresses from the code written: {args.recipe_out}")
    print()
    for note in result.notes():
        print(note)
    if result.languages:
        print("read: " + ", ".join(f"{k} {v}" for k, v in sorted(result.languages.items(), key=lambda x: -x[1])))
    for error in result.errors[:10]:
        print(f"warning: {error}", file=sys.stderr)
    return _exit_code(args, findings)


def read_code(args, recipe: dict[str, Any]) -> CodeResult | None:
    """For ``scan --code``: read the source first, and give its addresses to the live scan."""
    if not args.code:
        return None
    if not Path(args.code).exists():
        print(f"no such file or folder: {args.code}", file=sys.stderr)
        raise SystemExit(2)
    result = scan_code(args.code, log=_log(args.quiet))
    recipe.update(live_targets(result.routes))
    print(f"source code: {len(result.findings)} findings in {result.files} files, {len(recipe['code_endpoints'])} addresses for the live scan", file=sys.stderr)
    return result


def add_code_findings(result: Any, code: CodeResult | None) -> None:
    """Put code findings and live findings into one report."""
    if not code:
        return
    result.store.extend(code.findings)
    result.findings = result.store.all()
    result.stats.findings_count = len(result.findings)
    result.stats.checks_run.append("code")
    result.stats.limits.setdefault("notes", []).extend(code.notes())
    result.stats.errors += code.errors


def _outputs(p) -> None:
    p.add_argument("--out", default="", help="findings JSON output path")
    p.add_argument("--report", default="", help="write a Markdown report to this path")
    p.add_argument("--html", default="", help="write a one-file HTML report to this path")
    p.add_argument("--sarif", default="", help="write SARIF 2.1.0 to this path (code hosting sites show it next to the line)")
    p.add_argument("--json", action="store_true", help="print everything as JSON")
    p.add_argument("--name", default="", help="name on the report")
    p.add_argument("--min-severity", choices=SEVERITY_ORDER, default="info", help="leave out findings below this level")
    p.add_argument("--sure", action="store_true", help="leave out findings marked as heuristic (hints)")
    p.add_argument("--fail-on", choices=SEVERITY_ORDER, default="", help="exit with code 1 when a finding of this level or higher exists (for build pipelines)")
    p.add_argument("--max", type=int, default=60, help="how many findings to print")
    p.add_argument("--quiet", action="store_true")


def add_commands(sub) -> None:
    p = sub.add_parser("code", help="read source code, build files, cloud files and app files for security mistakes (nothing is run)")
    p.add_argument("path", help="file or folder")
    p.add_argument("--tests", action="store_true", help="also read tests and examples")
    p.add_argument("--workers", type=int, default=0, help="number of processes (default: one per processor, at most 8)")
    p.add_argument("--recipe-out", default="", help="write the web addresses found in the code as a recipe for 'ombh scan'")
    _outputs(p)
    p.set_defaults(func=cmd_code)

    p = sub.add_parser("host", help="read-only check of this computer: processor flaws, kernel, packages, container escape conditions, settings")
    _outputs(p)
    p.set_defaults(func=cmd_host)

    p = sub.add_parser("bugs", help="catalogue of named bugs and bug classes, what finds them, and search in published advisories")
    p.add_argument("action", nargs="?", choices=["list", "show", "search", "package", "coverage", "matrix"], default="list")
    p.add_argument("text", nargs="*", help="words, a name or a CVE number; for 'package': ecosystem, name and version")
    p.add_argument("--kind", choices=["named", "class"], default="", help="only named bugs or only bug classes")
    p.add_argument("--category", default="", help="only this category, for example Injection")
    p.add_argument("--sure", choices=["proof", "likely", "hint", "no"], default="", help="only bugs that are found with this certainty")
    p.add_argument("--severity", choices=["critical", "high", "medium", "low"], default="", help="for 'search': only this level")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--compare", default="", metavar="CSV", help="for 'coverage': look up every row of your own bug list")
    p.add_argument("--csv", default="", help="for 'matrix': output file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_bugs)


# --- this computer ------------------------------------------------------------------------


def cmd_host(args) -> int:
    from .hostcheck import check_host

    result = check_host()
    findings = _enough(args, result.findings)
    if args.json:
        _dump({"stats": result.stats(), "findings": [f.to_dict() for f in findings]})
        return _exit_code(args, findings)
    _show(findings, args.max)
    _write(args, findings, result.stats(), args.name or "this computer", "read-only check by its own user")
    print()
    print(", ".join(f"{k}: {v}" for k, v in result.facts.items()))
    for note in result.notes:
        print(note)
    return _exit_code(args, findings)


# --- the bug catalogue and the advisory database --------------------------------------------


def _bug_line(entry: dict[str, Any]) -> str:
    cves = " ".join(entry["cve"][:2])
    return f"{paint(format(entry['sure'], '7'), entry['sure'])} {paint(format(entry['severity'], '9'), entry['severity'])} {entry['name'][:44]:44} {cves:29} {', '.join(entry['found_by'][:3]) or '-'}"


def cmd_bugs(args) -> int:
    from . import bugs, intel
    from .intel.advisories import Advisories

    words = " ".join(args.text)
    if args.action == "list":
        rows = bugs.search(words, kind=args.kind, category=args.category, sure=args.sure)
        if args.json:
            return _dump(rows)
        for entry in rows:
            print(_bug_line(entry))
        print(f"\n{len(rows)} entries. " + ". ".join(f"{k} = {v}" for k, v in bugs.catalogue()["sure"].items()))
        return 0
    if args.action == "show":
        rows = bugs.search(words)
        rows = [r for r in rows if words.lower() in (r["name"].lower(), r["id"].lower())] or rows
        if args.json:
            return _dump(rows)
        for entry in rows[:10]:
            known = [k for k in map(intel.exploited, entry["cve"]) if k]
            print(f"{paint(entry['name'], 'bold')}  ({entry['category']}, {entry['severity']}, {entry['cwe']}{', ' + entry['capec'] if entry.get('capec') else ''})")
            for label, text in (("CVE", " ".join(entry["cve"])), ("sure", f"{entry['sure']}: {bugs.catalogue()['sure'][entry['sure']]}"), ("found by", " ".join(entry["found_by"])), ("note", entry["note"]), ("attacks", f"known to be used in real attacks since {known[0]['added']} (CISA KEV)" if known else "")):
                if text:
                    print(f"  {label + ':':10} {paint(text, entry['sure']) if label == 'sure' else text}")
            for command in bugs.commands(entry):
                print(f"  {'run:':10} {command}")
            print()
        if not rows:
            print("not in the catalogue. Published advisories: ombh bugs search " + words, file=sys.stderr)
        return 0 if rows else 1
    if args.action == "coverage":
        result: dict[str, Any] = {"catalogue": bugs.coverage()}
        if args.compare:
            try:
                result["compared"] = bugs.compare_csv(args.compare)
            except (OSError, UnicodeDecodeError) as exc:
                print(f"cannot read {args.compare}: {exc}", file=sys.stderr)
                return 2
        with Advisories() as data:
            result["advisories"] = data.status()
        if args.json:
            return _dump(result)
        for kind, counts in result["catalogue"].items():
            print(f"{'named bugs' if kind == 'named' else 'bug classes'}: " + ", ".join(f"{n} {k}" for k, n in counts.items()))
        if args.compare:
            compared = result["compared"]
            print(f"{args.compare}: {compared['rows']} rows, " + ", ".join(f"{n} {k}" for k, n in compared["found"].items()) + f", {len(compared['unknown'])} not in the catalogue")
            for name in compared["unknown"][:20]:
                print(f"  not in the catalogue: {name}")
        print(f"published advisories: {result['advisories']['total_records']} ({'downloaded' if result['advisories']['downloaded'] else 'bundled critical ones; get all with: ombh intel update --advisories'})")
        print("\n" + "\n".join(f"{k} = {v}" for k, v in bugs.catalogue()["sure"].items()))
        return 0
    if args.action == "matrix":
        path = args.csv or "bug-matrix.csv"
        print(f"{bugs.write_csv(path)} rows written: {path}")
        return 0
    with Advisories() as data:
        if args.action == "package":
            if len(args.text) != 3:
                print("give three words: ecosystem, name and version, for example: ombh bugs package npm lodash 4.17.20", file=sys.stderr)
                return 2
            asked = "cpe" if args.text[0].lower() == "nvd" else args.text[0].lower()
            ecosystem = next((e for e in (*LANGUAGES, *data.sources, CPE) if e.lower() == asked), args.text[0])
            hits = data.check(ecosystem, args.text[1], args.text[2])
            if args.json:
                return _dump([vars(h) for h in hits])
            for h in hits[: args.limit]:
                print(f"{paint(format(h.severity, '9'), h.severity)} {h.cve or h.id:20} {'MALICIOUS ' if h.malicious else ''}{h.title[:110]}" + (f"  [fixed in {h.fixed}]" if h.fixed else ""))
            if data.covers(ecosystem):
                source = f"{ecosystem} advisories {data.age(ecosystem)}"
            elif ecosystem == CPE:
                years = sorted(s.removeprefix("NVD ") for s in data.sources if s.startswith("NVD "))
                source = f"NVD, {len(years)} year{'s' if len(years) != 1 else ''} from {years[0]} to {years[-1]}, {data.age('NVD ' + years[-1])}" if years else "no NVD data yet; get it with: ombh intel update --nvd 2002-2026"
            else:
                source = "bundled critical advisories only; get all with: ombh intel update --advisories"
            print(f"\n{len(hits)} published problems ({source})")
            return 0
        rows = data.search(words, args.limit, args.severity)
        attacks = intel.search_kev(words, limit=args.limit) if words and not args.severity else []
        if args.json:
            return _dump({"advisories": rows, "known_exploited": attacks})
        for r in rows:
            cve = next((a for a in r["aliases"].split() if a.startswith("CVE-")), "")
            print(f"{paint(format(r['severity'], '9'), r['severity'])} {r['score'] or '':<5} {r['id']:22} {cve:17} {r['title'][:100]}")
        for r in attacks:
            print(f"attacked  since {r['added']} {r['cve']:17} {r['vendor']} {r['product']}: {r['name']}")
        print(f"\n{len(rows)} advisories, {len(attacks)} known exploited vulnerabilities")
        return 0


def _years(text: str) -> list[int]:
    out: list[int] = []
    for part in filter(None, text.split(",")):
        first, _, last = part.partition("-")
        if not (first.isdigit() and (last or first).isdigit() and 2002 <= int(first) <= int(last or first) <= 2100):
            raise ValueError(f"not a year or a range of years from 2002 on: {part}")
        out += range(int(first), int(last or first) + 1)
    return list(dict.fromkeys(out))


def update_advisories(args) -> int:
    """The part of ``ombh intel update`` that fills the advisory database."""
    from .hostcheck import HostCheck
    from .intel import advisories

    names = [n.strip() for n in args.advisories.split(",") if n.strip()]
    ecosystems = [e for n in names for e in (LANGUAGES if n == "all" else [next((known for known in LANGUAGES if known.lower() == n.lower()), n)])]
    if args.system:
        own = HostCheck().ecosystem()
        if not own:
            print("there are no advisories for this operating system", file=sys.stderr)
            return 2
        ecosystems.append(own)
    try:
        done = advisories.update(dict.fromkeys(ecosystems), _years(args.nvd), minimum=args.min_score, log=lambda m: print(m, file=sys.stderr))
    except (OSError, ValueError) as exc:
        print(f"update failed: {exc}", file=sys.stderr)
        return 1
    print(f"{sum(done.values())} advisories stored in {advisories.path()}")
    return 0
