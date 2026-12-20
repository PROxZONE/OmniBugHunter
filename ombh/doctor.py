"""Environment health checks for the OmniBugHunter defensive skills framework."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .skills import (
    DEFAULT_PLAYBOOKS_DIR,
    check_zero_dependency,
    load_skills,
    resolve_skills_dir,
    validate_directory,
)
from .skills.loader import config_path
from .skills.validator import EXPECTED_DOMAINS, EXPECTED_TOTAL

MIN_PYTHON = (3, 10)


@dataclass(frozen=True)
class Check:
    name: str
    status: str  # pass | warn | fail
    detail: str
    fix: str = ""


def _check_python() -> Check:
    if sys.version_info >= MIN_PYTHON:
        return Check("python", "pass", f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    return Check("python", "fail", f"Python {sys.version_info.major}.{sys.version_info.minor} is below {MIN_PYTHON[0]}.{MIN_PYTHON[1]}", "install Python 3.10 or newer")


def _check_package() -> Check:
    return Check("package", "pass", f"omnibughunter {__version__} importable")


def _check_bundled() -> Check:
    corpus = load_skills(DEFAULT_PLAYBOOKS_DIR)
    if not DEFAULT_PLAYBOOKS_DIR.is_dir():
        return Check("bundled_corpus", "fail", f"playbooks directory missing: {DEFAULT_PLAYBOOKS_DIR}", "reinstall the package or restore ombh/playbooks")
    count = len(corpus.skills)
    if count == EXPECTED_TOTAL and len(corpus.domains()) == len(EXPECTED_DOMAINS) and not corpus.errors:
        return Check("bundled_corpus", "pass", f"{count} skills across {len(EXPECTED_DOMAINS)} domains")
    return Check(
        "bundled_corpus",
        "fail",
        f"{count}/{EXPECTED_TOTAL} valid skills, {len(corpus.errors)} load error(s)",
        "run 'ombh skills validate' and restore missing playbook files",
    )


def _check_validation(skills_dir: Path) -> Check:
    report = validate_directory(skills_dir)
    if report.ok:
        stats = report.stats
        return Check("validation_gate", "pass", f"{stats.get('skills', 0)} skills validated in {skills_dir}")
    first = report.errors[0] if report.errors else "validation failed"
    return Check(
        "validation_gate",
        "fail",
        f"{len(report.errors)} error(s) in {skills_dir}; first: {first}",
        "run 'ombh skills validate' for the full report",
    )


def _check_zero_dep() -> Check:
    result = check_zero_dependency()
    if result["ok"]:
        return Check("zero_dependency", "pass", f"{result['core_files']} core modules use stdlib only; pyproject dependencies empty")
    first = result["issues"][0] if result["issues"] else "dependency bloat detected"
    return Check("zero_dependency", "fail", f"{len(result['issues'])} issue(s); first: {first}", "remove third-party imports from core modules or required dependencies")


def _check_mcp() -> Check:
    try:
        from .mcp_server import READ_ONLY_TOOLS, TOOL_ALLOWLIST, TOOLS
    except Exception as exc:  # noqa: BLE001 - doctor reports import failures
        return Check("mcp_server", "fail", f"cannot import MCP server: {exc}", "reinstall ombh or fix the import error")
    names = [tool["name"] for tool in TOOLS]
    if set(names) != set(READ_ONLY_TOOLS):
        return Check("mcp_server", "fail", "MCP tool schemas do not match READ_ONLY_TOOLS", "update TOOLS and READ_ONLY_TOOLS together")
    if not set(names) <= set(TOOL_ALLOWLIST):
        return Check("mcp_server", "fail", "MCP server exposes a tool outside the allowlist", "remove the tool or add it to the read-only allowlist")
    return Check("mcp_server", "pass", f"{len(names)} allowlisted read-only tools")


def _check_workspace(cwd: Path) -> Check:
    if not cwd.is_dir():
        return Check("workspace", "fail", f"workspace directory does not exist: {cwd}", "pass an existing --dir")
    if os.access(cwd, os.W_OK):
        return Check("workspace", "pass", f"workspace writable: {cwd}")
    return Check("workspace", "warn", f"workspace not writable: {cwd}", "use a writable --out directory for exports")


def _check_config() -> Check:
    path = config_path()
    if not path.is_file():
        return Check("config", "pass", "no config file; using bundled playbooks and environment defaults")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return Check("config", "fail", f"config unreadable: {path}: {exc}", "fix or remove the config file")
    if not isinstance(data, dict):
        return Check("config", "fail", f"config must be a JSON object: {path}", "replace the config file with a JSON object")
    return Check("config", "pass", f"config loaded: {path}")


def _check_providers() -> Check:
    try:
        from .ai.providers import list_providers
    except Exception as exc:  # noqa: BLE001 - optional subsystem
        return Check("providers", "warn", f"provider module unavailable: {exc}", "AI triage stays optional; no action needed for skills")
    ready = [p["provider"] for p in list_providers() if p.get("available")]
    if ready:
        return Check("providers", "pass", f"{len(ready)} LLM provider(s) configured: {', '.join(ready)}")
    return Check("providers", "warn", "no LLM provider keys configured (optional for skills and scans)", "set a provider key only if you need AI triage")


def _check_xdg() -> Check:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Check("xdg_paths", "pass", f"config base: {base}")


def run_doctor(*, skills_dir: str | Path | None = None, cwd: str | Path | None = None) -> dict[str, Any]:
    workdir = Path(cwd).expanduser() if cwd is not None else Path.cwd()
    resolved = resolve_skills_dir(skills_dir)
    checks = [
        _check_python(),
        _check_package(),
        _check_bundled(),
        _check_validation(resolved),
        _check_zero_dep(),
        _check_mcp(),
        _check_workspace(workdir),
        _check_config(),
        _check_xdg(),
        _check_providers(),
    ]
    summary = {
        "pass": sum(1 for c in checks if c.status == "pass"),
        "warn": sum(1 for c in checks if c.status == "warn"),
        "fail": sum(1 for c in checks if c.status == "fail"),
    }
    return {
        "ok": summary["fail"] == 0,
        "version": __version__,
        "python": sys.version.split()[0],
        "skills_dir": str(resolved),
        "summary": summary,
        "checks": [asdict(c) for c in checks],
    }


def format_doctor(report: dict[str, Any]) -> str:
    lines: list[str] = []
    marks = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}
    for check in report["checks"]:
        lines.append(f"[{marks.get(check['status'], check['status'].upper())}] {check['name']}: {check['detail']}")
        if check.get("fix"):
            lines.append(f"       fix: {check['fix']}")
    s = report["summary"]
    lines.append("")
    lines.append(
        f"environment: {'healthy' if report['ok'] else 'issues found'} "
        f"({s['pass']} pass, {s['warn']} warn, {s['fail']} fail) — skills: {report['skills_dir']}"
    )
    return "\n".join(lines)
