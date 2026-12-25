"""Reads a source folder and reports security mistakes. Nothing in the folder is run, imported or changed."""

from __future__ import annotations

import hashlib
import os
import re
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from ..intel.advisories import Advisories
from ..models import Finding
from ..scanner.client_side import _PLACEHOLDER, SECRET_RULES, _entropy_ok
from .files import check_file
from .flows import KINDS as FLOWS
from .flows import SOURCES, Known, analyse, find_flows, find_weak_random, merge
from .native import KINDS as MEMORY
from .native import find_memory_bugs
from .packages import Package, check_packages, is_package_file, read_packages
from .routes import Route, find_routes
from .rules import RULES, find_patterns
from .slow_regex import find_slow
from .text import language_of, lex

SKIP_FOLDERS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party", "dist", "build", "target", "out", ".next", ".nuxt", "venv", ".venv", "env", "site-packages",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".gradle", ".idea", "Pods", "coverage", ".terraform",
}
_TESTS = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs|fixtures?|testdata|mocks?|e2e|examples?)/|(?:^|/)(?:test_[^/]+|[^/]+[._-](?:test|spec|tests))\.\w+$", re.I)
_IGNORE = re.compile(r"ombh:\s*ignore(?:\[([\w, -]+)\])?")
MAX_BYTES = 1_500_000
_BROWSER = ("dom_xss", "prototype_pollution", "post_message", "dom_clobbering")


def _count(number: int, what: str) -> str:
    return f"{number} {what}{'' if number == 1 else 's'}"


@dataclass
class CodeResult:
    findings: list[Finding] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    files: int = 0
    lines: int = 0
    languages: dict[str, int] = field(default_factory=dict)
    skipped: dict[str, int] = field(default_factory=dict)  # reason: number of files
    ignored: int = 0  # findings switched off with a comment
    packages: list[Package] = field(default_factory=list)
    package_data: str = ""  # which advisories the packages were compared with
    errors: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0

    def stats(self, target: str) -> dict[str, Any]:
        """The same fields a live scan has, for the reports."""
        return {
            "target": target, "checks_run": ["code"], "findings_count": len(self.findings), "elapsed_ms": self.elapsed_ms, "errors": self.errors, "targets": [target], "finished": not self.errors,
            "technologies": {k: _count(v, 'file') for k, v in sorted(self.languages.items(), key=lambda x: -x[1])}, "coverage": self.notes(),
        }

    def notes(self) -> list[str]:
        out = [f"{_count(self.files, 'file')} with {_count(self.lines, 'line')} were read; nothing was run"]
        out += [f"{_count(count, 'file')} left out: {reason}" for reason, count in sorted(self.skipped.items())]
        if self.packages:
            out.append(f"{_count(len(self.packages), 'package')} with an exact version compared with {self.package_data}")
        if self.ignored:
            out.append(f"{_count(self.ignored, 'finding')} switched off with an 'ombh: ignore' comment")
        return out


def _finding(path: str, line: int, ident: str, title: str, bug_class: str, severity: str, cwe: str, confidence: str, text: str, fix: str, why: str = "", tags: tuple[str, ...] = ()) -> Finding:
    # The id does not contain the line number, so a finding stays the same when code above it changes.
    key = "|".join((bug_class, path, ident, "".join(text.split())))
    return Finding(
        title=title, bug_class=bug_class, severity=severity, url=f"{path}#L{line}", method="CODE", parameter=ident, confidence=confidence, description=(why or f"{title}.") + f" Line {line}: {text}", impact=_impact(bug_class),
        remediation=fix, cwe=cwe, evidence=[{"notes": f"{path}:{line}\n{text}"}], tags=["code", *tags], id=hashlib.sha256(key.encode()).hexdigest()[:12], check="code",
    )


_IMPACTS = (
    ("memory.", "Attackers can crash the program, read its memory or run their own code."), ("injection.sql", "Attackers can read or change the database."), ("injection.command", "Attackers can run their own commands on the server."),
    ("injection.path", "Attackers can read or write files they should not reach."), ("injection", "Attackers can make the program do something it was not built for."), ("deserialization", "Attackers can run their own code on the server."),
    ("crypto", "Protected data or logins can be read or forged."), ("auth", "Attackers can take over accounts."), ("access_control", "People can see or change data of others."), ("supply_chain", "Foreign code can get into the product."),
    ("cloud", "A break-in at one place spreads to the whole system."), ("dos", "One small request can keep the server busy or stop it."), ("race_condition", "Two requests at the same time can break the rules, for example spend money twice."),
    ("business_logic", "Prices, discounts or stock can be wrong or abused."), ("exposure.secret", "Whoever reads the code can use the secret."), ("llm", "Attackers can steer the AI and what it is allowed to do."), ("mobile", "Other apps or people near the phone can reach data of the app."),
    ("ssrf", "Attackers can reach internal systems and cloud keys through the server."), ("client", "A crafted page or link can act in the visitor's name."),
)


def _impact(bug_class: str) -> str:
    return next((text for prefix, text in _IMPACTS if bug_class.startswith(prefix)), "The program can behave in a way that was not planned.")


def _secrets(path: str, text: str) -> list[Finding]:
    out, seen = [], set()
    for kind, severity, pattern, remark in SECRET_RULES:
        for match in re.finditer(pattern, text):
            value = match.group(match.lastindex or 0)
            if kind.startswith("Hard-coded") and (_PLACEHOLDER.search(value) or not _entropy_ok(value)):
                continue
            if re.search(r"EXAMPLE|example\.(?:com|org)|localhost|127\.0\.0\.1|\$\{|%\(|\{\w*\}|user:pass|:password@|:pass@|:secret@", value):
                continue
            line, masked = text.count("\n", 0, match.start()) + 1, f"{value[:6]}… ({len(value)} characters)"
            if (kind, masked) not in seen:
                seen.add((kind, masked))
                out.append(_finding(path, line, "secret", f"{kind} in the source code", "exposure.secret", severity, "CWE-798", "likely", f"{kind}: {masked}", "Revoke it now, take it out of the history, and read it from a secret store.", remark, ("secret",)))
    return out[:20]


def _browser_checks(path: str, code: str) -> list[Finding]:
    """The script checks of the live scan, used on a file."""
    from ..scanner.base import get_checks

    fake: Any = SimpleNamespace(discovery=SimpleNamespace(script_bodies={path: code}, inline_scripts=[]))
    out = []
    for check in get_checks(list(_BROWSER), active=False):
        for found in check.run(fake):
            quoted = next((part for part in re.findall(r"[^\s].{12,}", str((found.evidence or [{}])[0].get("notes", ""))) if part), "")
            place = next((code.find(probe) for probe in (quoted[:60], quoted[-30:], found.parameter.split(" ")[0]) if probe and probe in code), 0)
            out.append(_finding(path, code.count("\n", 0, place) + 1, check.name, found.title, found.bug_class, found.severity, found.cwe, found.confidence, quoted[:300], found.remediation, tags=tuple(found.tags)))
    return out


def scan_text(path: str, text: str, siblings: set[str] | None = None, shared: Known | None = None) -> tuple[list[Finding], list[Route], int]:
    """(findings, routes, findings switched off by a comment) for one file."""
    language = language_of(path)
    code, spans = lex(text, language)
    out = _secrets(path, text)
    for flow in find_flows(code, language, shared):
        title, bug_class, severity, cwe, fix = FLOWS[flow.kind]
        out.append(_finding(path, flow.line, f"flow-{flow.kind}", title, bug_class, severity, cwe, "likely", flow.text, fix, f"The value comes from {flow.source} and reaches {f'a dangerous call inside {flow.through}()' if flow.through else 'this call'} without a check that this tool knows.", ("dataflow",)))
    flowed = {(f.bug_class.rsplit(".", 1)[-1], f.url) for f in out}
    for hit in find_patterns(code, language, path, spans):
        found = _finding(path, hit.line, hit.rule.id, hit.rule.title, hit.rule.bug_class, hit.rule.severity, hit.rule.cwe, hit.rule.confidence, hit.text, hit.rule.fix, hit.rule.why)
        if (hit.rule.bug_class.rsplit(".", 1)[-1], found.url) not in flowed:
            out.append(found)
    weak = next(r for r in RULES if r.id == "weak-random")
    for line, statement in find_weak_random(code, language):
        found = _finding(path, line, weak.id, weak.title, weak.bug_class, weak.severity, weak.cwe, "likely", statement, weak.fix, "The number ends up in a cookie, a session or a value with a secret-like name.")
        out = [f for f in out if (f.parameter, f.url) != (found.parameter, found.url)] + [found]
    if language == "c":
        for bug in find_memory_bugs(code):
            title, bug_class, severity, cwe, fix, confidence = MEMORY[bug.kind]
            more = f" See also line {bug.other_line}." if bug.other_line else ""
            out.append(_finding(path, bug.line, f"{bug.kind}:{bug.name}", title, bug_class, severity, cwe, confidence, bug.text, fix, f"{title}: {bug.name}.{more}"))
    for line, expression in find_slow(code, language):
        out.append(_finding(path, line, "slow-regex", "Regular expression can take for ever on a short text (ReDoS)", "dos.regex", "medium", "CWE-1333", "likely", expression[:200], "Write the repeated part so that it can match in one way only, limit the length of the text, or use an engine without backtracking (RE2)."))
    for issue in check_file(path, code, language, siblings or set()):
        out.append(_finding(path, issue.line, issue.id, issue.title, issue.bug_class, issue.severity, issue.cwe, issue.confidence, issue.text, issue.fix))
    out += _lock_order(path, code, language)
    if language == "javascript" and not re.search(r"\brequire\s*\(\s*[\"'](?:express|koa|fastify|fs|http)[\"']", code):
        out += _browser_checks(path, code)
    lines = text.split("\n")
    kept, off, seen = [], 0, set()
    for found in out:
        line = int(found.url.rsplit("#L", 1)[1])
        note = next((m for m in (_IGNORE.search(lines[n]) for n in (line - 1, line - 2) if 0 <= n < len(lines)) if m), None)
        if note and (not note.group(1) or found.parameter in re.split(r"[,\s]+", note.group(1))):
            off += 1
        elif found.id not in seen:
            seen.add(found.id)
            kept.append(found)
    return kept, find_routes(code, language, path), off


_LOCKS = {
    "python": r"^(\s*)(?:with\s+([\w.]*lock\w*)\s*:|([\w.]*lock\w*)\.acquire\s*\()", "java": r"^(\s*)(?:synchronized\s*\(\s*([\w.]+)\s*\)|([\w.]*[lL]ock\w*)\.lock\s*\()", "go": r"^(\s*)(?:()([\w.]+)\.Lock\s*\()", "csharp": r"^(\s*)(?:lock\s*\(\s*([\w.]+)\s*\))", "c": r"^(\s*)(?:pthread_mutex_lock\s*\(\s*&?([\w.\->]+))",
}


def _lock_order(path: str, code: str, language: str) -> list[Finding]:
    """Two locks that are taken in one order here and in the other order there can block each other for ever."""
    if language not in _LOCKS:
        return []
    pairs: dict[tuple[str, str], tuple[int, str]] = {}
    held: list[tuple[int, str]] = []
    out = []
    function = re.compile(r"^\s*(?:def |func |(?:public|private|protected|static)\b.*\(|\w[\w\s*]*\([^;]*\)\s*\{)")
    for number, line in enumerate(code.split("\n"), 1):
        if function.match(line) and not re.search(_LOCKS[language], line, re.I):
            held = []
        match = re.search(_LOCKS[language], line, re.I)
        released = re.search(r"([\w.\->]+)\.(?:release|unlock|Unlock)\s*\(|pthread_mutex_unlock\s*\(\s*&?([\w.\->]+)", line)
        if released and "defer" not in line:
            held = [h for h in held if h[1] != (released.group(1) or released.group(2))]
        if not match:
            continue
        indent = len(match.group(1).expandtabs(4))
        name = next((g for g in match.groups()[1:] if g), "")
        if language in ("python", "java", "csharp") and not re.search(r"\.(?:acquire|lock)\s*\(", line):
            held = [h for h in held if h[0] < indent]
        for _, first in held:
            if first != name:
                pairs.setdefault((first, name), (number, line.strip()))
                if (name, first) in pairs:
                    other = pairs[(name, first)][0]
                    out.append(_finding(path, number, f"lock-order:{'+'.join(sorted((first, name)))}", "Two locks are taken in different order (deadlock)", "concurrency.deadlock", "medium", "CWE-833", "likely", line.strip(), "Take the locks in the same order everywhere.", f"Here {first} is held while {name} is taken; line {other} does it the other way round."))
        held.append((indent, name))
    return out


_shared: dict[str, Known] = {}  # what the functions of the whole project do, per language


def _use(shared: dict[str, Known]) -> None:
    _shared.clear()
    _shared.update(shared)


def _summaries(item: tuple[str, str, frozenset[str]]) -> tuple[str, Known]:
    """First round: what every function of a file returns, and which parameters reach a dangerous call."""
    full, path, _ = item
    language = language_of(path)
    try:
        code = lex(Path(full).read_bytes().decode("utf-8", "replace").replace("\r\n", "\n"), language)[0]
        return language, analyse(code, language)[1]
    except (OSError, RecursionError, re.error, ValueError, IndexError):
        return language, {}  # the second round reports the problem


def _job(item: tuple[str, str, frozenset[str]]) -> tuple[str, list[Finding], list[Route], int, int, str]:
    full, path, siblings = item
    try:
        text = Path(full).read_bytes().decode("utf-8", "replace").replace("\r\n", "\n")
        findings, routes, off = scan_text(path, text, set(siblings), _shared.get(language_of(path)))
    except (OSError, RecursionError, re.error, ValueError, IndexError) as exc:
        return path, [], [], 0, 0, f"{path}: {type(exc).__name__}: {exc}"
    return path, findings, routes, off, text.count("\n") + 1, ""


def _collect(root: Path, tests: bool, skipped: dict[str, int]) -> list[tuple[str, str, frozenset[str]]]:
    if root.is_file():
        return [(str(root), root.name, frozenset(p.name for p in root.parent.iterdir()))]
    out = []

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    for folder, names, files in os.walk(root, followlinks=False):
        names[:] = sorted(n for n in names if n not in SKIP_FOLDERS and not (Path(folder) / n / "pyvenv.cfg").exists())
        together = frozenset(files)
        for name in sorted(files):
            full = Path(folder) / name
            path = full.relative_to(root).as_posix()
            if not language_of(path) or full.is_symlink():
                continue
            if not tests and _TESTS.search(path):
                skip("tests and examples (add --tests to read them)")
            elif re.search(r"\.min\.(?:js|mjs)$|\.bundle\.js$|(?:^|/)(?:package-lock|composer\.lock|yarn\.lock|pnpm-lock)", path):
                skip("packed or generated")
            elif full.stat().st_size > MAX_BYTES:
                skip("larger than 1.5 MB")
            else:
                out.append((str(full), path, together))
    return out


def _by_language(found: list[tuple[str, Known]]) -> dict[str, Known]:
    return {language: merge([k for name, k in found if name == language]) for language in {name for name, _ in found}}


def _package_files(root: Path, tests: bool) -> list[Package]:
    """Lock files are read as lists only. They can be large, so the size limit for code does not apply."""
    files = [root] if root.is_file() else []
    if not files:
        for folder, names, found in os.walk(root, followlinks=False):
            names[:] = sorted(n for n in names if n not in SKIP_FOLDERS)
            files += [Path(folder) / name for name in sorted(found)]
    out = []
    for full in files:
        path = full.name if full == root else full.relative_to(root).as_posix()
        if is_package_file(path) and not full.is_symlink() and (tests or not _TESTS.search(path)) and full.stat().st_size < 40_000_000:
            out += read_packages(path, full.read_text(encoding="utf-8", errors="replace"))
    return out


def scan_code(root: str | Path, *, tests: bool = False, workers: int | None = None, advisories: Path | None = None, log: Callable[[str], None] = lambda _: None) -> CodeResult:
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(root)
    began = time.monotonic()
    result = CodeResult()
    jobs = _collect(root, tests, result.skipped)
    log(f"[code] reading {len(jobs)} files")
    count = min(workers or os.cpu_count() or 1, 8)
    programs = [j for j in jobs if language_of(j[1]) in SOURCES]
    if count > 1 and len(jobs) > 60:
        with ProcessPoolExecutor(count) as pool:
            first = list(pool.map(_summaries, programs, chunksize=8))
        shared = _by_language(first)
        with ProcessPoolExecutor(count, initializer=_use, initargs=(shared,)) as pool:
            answers = list(pool.map(_job, jobs, chunksize=8))
    else:
        _use(_by_language([_summaries(j) for j in programs]))
        answers = [_job(j) for j in jobs]
        _use({})
    for path, findings, routes, off, lines, error in answers:
        result.findings += findings
        result.routes += routes
        result.ignored += off
        result.lines += lines
        if error:
            result.errors.append(error)
            continue
        result.files += 1
        language = language_of(path)
        result.languages[language] = result.languages.get(language, 0) + 1
    result.packages = _package_files(root, tests)
    if result.packages:
        with Advisories(advisories) as data:
            log(f"[code] comparing {len(result.packages)} packages with published advisories")
            missing = sorted({p.ecosystem for p in result.packages if not data.covers(p.ecosystem)})
            oldest = min((p.ecosystem for p in result.packages), key=lambda e: data.sources.get(e, ("",))[0])
            result.package_data = f"the published advisories ({data.age(oldest)})" if not missing else f"the bundled critical advisories only for {', '.join(missing)} (get all of them with: ombh intel update --advisories)"
            result.findings += check_packages(result.packages, data)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    result.findings.sort(key=lambda f: (order[f.severity], {"confirmed": 0, "likely": 1}.get(f.confidence, 2), f.url))
    result.elapsed_ms = round((time.monotonic() - began) * 1000, 1)
    return result


def live_targets(routes: list[Route]) -> dict[str, list]:
    """What the live scan should visit: ``code_seeds`` to open and ``code_endpoints`` to test."""
    from ..scanner.discovery import DESTRUCTIVE

    seeds, endpoints, seen = [], [], set()
    for route in routes:
        key = (route.method, route.path, tuple(route.query), tuple(route.body))
        if key in seen or DESTRUCTIVE.search(route.path) or route.method == "DELETE":
            continue
        seen.add(key)
        endpoints.append(route.to_endpoint())
        if route.method == "GET":
            seeds.append(route.path)
    return {"code_seeds": list(dict.fromkeys(seeds))[:300], "code_endpoints": endpoints[:500]}
