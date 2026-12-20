"""Validation gate for the defensive skills framework.

Checks corpus structure (20 domains x 10 skills), per-skill schema, duplicate
clusters, manifest hashes, zero-dependency core integrity and absence of
offensive content markers.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .loader import DEFAULT_PLAYBOOKS_DIR, PACKAGE_ROOT, load_skills, skill_files
from .schema import FrontMatterError, parse_front_matter
from .store import cluster_duplicates, content_hash

EXPECTED_DOMAINS = (
    "Auth",
    "Authorization",
    "Cryptography",
    "InputValidation",
    "SessionManagement",
    "ApiSecurity",
    "DataProtection",
    "LoggingMonitoring",
    "Configuration",
    "DependencySupplyChain",
    "SecretsManagement",
    "FileHandling",
    "BusinessLogic",
    "CloudSecurity",
    "ContainerSecurity",
    "ClientSide",
    "NetworkTransport",
    "SecureDevelopment",
    "PrivacyCompliance",
    "AiSecurity",
)
EXPECTED_PER_DOMAIN = 10
EXPECTED_TOTAL = len(EXPECTED_DOMAINS) * EXPECTED_PER_DOMAIN
ALLOWED_OPTIONAL_EXTRAS = frozenset({"llm", "dev"})

SAFETY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("reverse-shell", re.compile(r"\breverse\s+shell\b", re.I)),
    ("bind-shell", re.compile(r"\bbind\s+shell\b", re.I)),
    ("shellcode", re.compile(r"\bshellcode\b", re.I)),
    ("meterpreter", re.compile(r"\bmeterpreter\b", re.I)),
    ("mimikatz", re.compile(r"\bmimikatz\b", re.I)),
    ("cobalt-strike", re.compile(r"\bcobalt\s+strike\b", re.I)),
    ("metasploit", re.compile(r"\bmetasploit\b", re.I)),
    ("msfvenom", re.compile(r"\bmsfvenom\b", re.I)),
    ("sqlmap", re.compile(r"\bsqlmap\b", re.I)),
    ("hashcat", re.compile(r"\bhashcat\b", re.I)),
    ("john-the-ripper", re.compile(r"\bjohn\s+the\s+ripper\b", re.I)),
    ("hydra", re.compile(r"\bhydra\s+-", re.I)),
    ("netcat-exec", re.compile(r"\b(?:nc|netcat)\s+-[a-z]*e\b", re.I)),
    ("interactive-shell", re.compile(r"bash\s+-i\s+>&", re.I)),
    ("dev-tcp", re.compile(r"/dev/tcp/", re.I)),
    ("exploit-db", re.compile(r"\bexploit-db\b", re.I)),
    ("payload", re.compile(r"\bpayloads?\b", re.I)),
    ("evilginx", re.compile(r"\bevilginx\b", re.I)),
    ("responder", re.compile(r"\bresponder\.py\b", re.I)),
    ("pipe-to-shell", re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba|z|da)?sh\b", re.I)),
    ("destructive-rm", re.compile(r"\brm\s+-rf\s+/(?:\s|$)", re.I)),
    ("world-writable", re.compile(r"\bchmod\s+777\b", re.I)),
    ("attack-template", re.compile(r"\battack\s+templates?\b", re.I)),
    ("evasion-table", re.compile(r"\bevasion\s+(?:bypass\s+)?(?:tables?|cheatsheets?)\b", re.I)),
    ("weaponized", re.compile(r"\bweaponized\b", re.I)),
)


@dataclass
class ValidationReport:
    root: str
    strict: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)
    duplicate_clusters: list[dict[str, object]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def add_error(self, message: str) -> None:
        self.errors.append(message)

    def add_warning(self, message: str) -> None:
        if self.strict:
            self.errors.append(f"[strict] {message}")
        else:
            self.warnings.append(message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "strict": self.strict,
            "root": self.root,
            "errors": self.errors,
            "warnings": self.warnings,
            "stats": self.stats,
            "checks": self.checks,
            "duplicate_clusters": self.duplicate_clusters,
        }


def check_structure(root: Path, report: ValidationReport) -> None:
    issues: list[str] = []
    if not root.is_dir():
        report.add_error(f"skills directory not found: {root}")
        report.checks["corpus-structure"] = {"ok": False, "issues": [f"missing directory: {root}"]}
        return
    present = sorted(p.name for p in root.iterdir() if p.is_dir() and not p.name.startswith((".", "_")))
    missing = [d for d in EXPECTED_DOMAINS if d not in present]
    extra = [d for d in present if d not in EXPECTED_DOMAINS]
    for d in missing:
        issues.append(f"missing domain folder: {d}")
    for d in extra:
        issues.append(f"unexpected domain folder: {d}")
    per_domain: dict[str, int] = {}
    total = 0
    for domain in EXPECTED_DOMAINS:
        folder = root / domain
        if not folder.is_dir():
            continue
        count = len(list(folder.glob("*.md")))
        per_domain[domain] = count
        total += count
        if count != EXPECTED_PER_DOMAIN:
            issues.append(f"{domain}: expected {EXPECTED_PER_DOMAIN} skills, found {count}")
        other = sorted(p.name for p in folder.iterdir() if p.is_file() and p.suffix != ".md")
        for name in other:
            issues.append(f"{domain}: unexpected non-skill file {name}")
    if total != EXPECTED_TOTAL:
        issues.append(f"total skills: expected {EXPECTED_TOTAL}, found {total}")
    for issue in issues:
        report.add_error(issue)
    report.stats = {
        "domains": len([d for d in EXPECTED_DOMAINS if d in present]),
        "skills": total,
        "per_domain": per_domain,
    }
    report.checks["corpus-structure"] = {"ok": not issues, "issues": issues}


def check_schema(root: Path, report: ValidationReport) -> None:
    corpus = load_skills(root)
    issues = list(corpus.errors)
    for issue in issues:
        report.add_error(issue)
    report.checks["schema"] = {
        "ok": not issues,
        "valid_skills": len(corpus.skills),
        "issues": issues[:50],
    }


def check_duplicates(root: Path, report: ValidationReport) -> None:
    corpus = load_skills(root)
    clusters = cluster_duplicates(corpus.skills)
    report.duplicate_clusters = clusters
    issues: list[str] = []
    for cluster in clusters:
        label = f"duplicate cluster ({cluster['reason']}, similarity {cluster['max_similarity']}): {', '.join(cluster['skills'])}"
        if cluster["reason"] == "identical-content":
            issues.append(label)
            report.add_error(label)
        else:
            report.add_warning(label)
    report.checks["duplicates"] = {
        "ok": not issues,
        "clusters": len(clusters),
        "issues": issues,
    }


def check_manifest(root: Path, report: ValidationReport) -> None:
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        report.checks["manifest-integrity"] = {"ok": True, "manifest": None, "note": "no manifest present"}
        return
    issues: list[str] = []
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        issues.append(f"manifest.json unreadable: {exc}")
        manifest = {}
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files, dict):
        issues.append("manifest.json: missing 'files' map")
        files = {}
    actual: dict[str, str] = {}
    for path, _domain in skill_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            actual[rel] = content_hash(path.read_bytes())
        except OSError as exc:
            issues.append(f"{rel}: cannot read: {exc}")
    for rel, digest in sorted(files.items()):
        if rel not in actual:
            issues.append(f"manifest lists missing file: {rel}")
        elif actual[rel] != digest:
            issues.append(f"integrity mismatch: {rel} differs from manifest hash")
    for rel in sorted(actual):
        if rel not in files:
            issues.append(f"file not listed in manifest: {rel}")
    counts = manifest.get("counts") if isinstance(manifest, dict) else None
    if isinstance(counts, dict):
        if counts.get("total") != len(actual):
            issues.append(f"manifest count mismatch: expected {counts.get('total')}, found {len(actual)}")
    for issue in issues:
        report.add_error(issue)
    report.checks["manifest-integrity"] = {
        "ok": not issues,
        "files": len(actual),
        "issues": issues[:50],
    }


def _stdlib_names() -> set[str]:
    names = getattr(sys, "stdlib_module_names", None)
    result = set(names) if names else {
        "abc", "argparse", "ast", "dataclasses", "datetime", "errno", "fnmatch", "hashlib",
        "json", "math", "os", "pathlib", "re", "shutil", "socket", "stat", "sys", "tempfile",
        "textwrap", "time", "typing", "urllib", "uuid", "__future__",
    }
    result.add("tomllib")
    return result


def _imports_for(path: Path) -> tuple[set[str], set[str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    external: set[str] = set()
    dynamic: set[str] = set()
    stdlib = _stdlib_names()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in stdlib and top != "ombh":
                    external.add(top)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                top = node.module.split(".")[0]
                if top not in stdlib and top != "ombh":
                    external.add(top)
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
            if name in {"__import__", "import_module"}:
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        top = arg.value.split(".")[0]
                        if top not in stdlib and top != "ombh":
                            dynamic.add(top)
    return external, dynamic


def _strip_toml_comment(line: str) -> str:
    quote = ""
    escaped = False
    for index, ch in enumerate(line):
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            return line[:index]
    return line


def _toml_value_complete(value: str) -> bool:
    quote = ""
    escaped = False
    depth = 0
    for ch in value:
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return not quote and depth <= 0


def _parse_toml_string_array(value: str) -> list[str]:
    parsed = ast.literal_eval(value)
    if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
        raise ValueError("expected an array of strings")
    return parsed


def _parse_pyproject_subset(text: str) -> dict[str, Any]:
    data: dict[str, Any] = {}
    section = ""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = _strip_toml_comment(lines[index]).strip()
        index += 1
        if not line:
            continue
        if line.startswith("[") and not line.startswith("[["):
            end = line.find("]")
            if end == -1:
                raise ValueError(f"unterminated section header: {line}")
            section = line[1:end].strip()
            continue
        if "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip().strip("\"'")
        while not _toml_value_complete(raw_value):
            if index >= len(lines):
                raise ValueError(f"unterminated value for {key}")
            raw_value += " " + _strip_toml_comment(lines[index]).strip()
            index += 1
        value = raw_value.strip()
        if section == "project" and key == "dependencies":
            data.setdefault("project", {})["dependencies"] = _parse_toml_string_array(value)
        elif section == "project.optional-dependencies":
            optional = data.setdefault("project", {}).setdefault("optional-dependencies", {})
            optional[key] = _parse_toml_string_array(value)
    return data


def check_zero_dependency(report: ValidationReport | None = None) -> dict[str, Any]:
    repo_root = PACKAGE_ROOT.parent
    issues: list[str] = []
    warnings: list[str] = []
    pyproject = repo_root / "pyproject.toml"
    if pyproject.is_file():
        try:
            text = pyproject.read_text(encoding="utf-8")
            try:
                import tomllib
            except ModuleNotFoundError:
                data = _parse_pyproject_subset(text)
            else:
                data = tomllib.loads(text)
        except Exception as exc:  # pragma: no cover - malformed project file
            issues.append(f"pyproject.toml unreadable: {exc}")
        else:
            project = data.get("project", {}) if isinstance(data, dict) else {}
            deps = project.get("dependencies", [])
            if deps:
                issues.append(f"core dependencies must be empty, found: {', '.join(map(str, deps))}")
            optional = project.get("optional-dependencies", {}) or {}
            if isinstance(optional, dict):
                extra = sorted(set(optional) - ALLOWED_OPTIONAL_EXTRAS)
                if extra:
                    issues.append(f"unexpected optional dependency groups: {', '.join(extra)}")
    core_files: list[Path] = sorted((PACKAGE_ROOT / "skills").glob("*.py"))
    for extra in ("doctor.py",):
        candidate = PACKAGE_ROOT / extra
        if candidate.is_file():
            core_files.append(candidate)
    for path in core_files:
        try:
            external, dynamic = _imports_for(path)
        except (OSError, SyntaxError) as exc:
            issues.append(f"{path.name}: cannot parse: {exc}")
            continue
        rel = path.relative_to(repo_root).as_posix()
        for module in sorted(external):
            issues.append(f"{rel}: non-stdlib import {module!r}")
        for module in sorted(dynamic):
            issues.append(f"{rel}: non-stdlib dynamic import {module!r}")
    result = {
        "ok": not issues,
        "core_files": len(core_files),
        "issues": issues,
        "warnings": warnings,
    }
    if report is not None:
        report.checks["zero-dependency"] = result
        for issue in issues:
            report.add_error(issue)
        for warning in warnings:
            report.add_warning(warning)
    return result


def scan_safety_text(text: str) -> list[str]:
    hits: list[str] = []
    for name, pattern in SAFETY_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def check_safety(root: Path, report: ValidationReport) -> None:
    issues: list[str] = []
    files = skill_files(root)
    if not files and root.is_dir():
        for md in sorted(root.rglob("*.md")):
            files.append((md, md.parent.name))
    for path, _domain in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            issues.append(f"{path.name}: cannot read: {exc}")
            continue
        hits = scan_safety_text(text)
        if hits:
            rel = path.relative_to(root).as_posix()
            issues.append(f"{rel}: forbidden content marker(s): {', '.join(hits)}")
    for issue in issues:
        report.add_error(issue)
    report.checks["offensive-content"] = {
        "ok": not issues,
        "scanned_files": len(files),
        "patterns": len(SAFETY_PATTERNS),
        "issues": issues[:50],
    }


def validate_directory(
    root: str | Path | None = None,
    *,
    strict: bool = False,
    check_gate: bool = True,
) -> ValidationReport:
    base = Path(root).expanduser() if root is not None else DEFAULT_PLAYBOOKS_DIR
    report = ValidationReport(root=str(base), strict=strict)
    check_structure(base, report)
    check_schema(base, report)
    check_duplicates(base, report)
    check_manifest(base, report)
    check_safety(base, report)
    if check_gate:
        check_zero_dependency(report)
    return report


def safety_summary() -> dict[str, Any]:
    return {"patterns": [name for name, _ in SAFETY_PATTERNS], "count": len(SAFETY_PATTERNS)}


__all__ = [
    "EXPECTED_DOMAINS",
    "EXPECTED_PER_DOMAIN",
    "EXPECTED_TOTAL",
    "SAFETY_PATTERNS",
    "ValidationReport",
    "check_zero_dependency",
    "cluster_duplicates",
    "scan_safety_text",
    "validate_directory",
]
