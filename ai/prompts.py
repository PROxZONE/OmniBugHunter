"""Versioned prompt files and structured defensive AppSec skill catalog (stdlib only)."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_CWE_RE = re.compile(r"^CWE-\d+$")
_OWASP_RE = re.compile(r"^(A|API|LLM)\d{2}:\d{4}$|^ASVS-\d+\.\d+|^SSDF-[A-Z]+\.\d+")

REQUIRED_SKILL_SECTIONS: tuple[str, ...] = (
    "## 1. Scope & Purpose",
    "## 2. Threat Model & Impact",
    "## 3. Architectural Review Checklist",
    "## 4. Safe Verification Criteria (Non-Destructive)",
    "## 5. Evidence & PII Redaction Checklist",
    "## 6. Triage Validation Gate",
    "## 7. Remediation & Hardening Guidance",
)

SUPPORTED_EXPORT_TARGETS: tuple[str, ...] = (
    "claude",
    "codex",
    "opencode",
    "hermes",
    "antigravity",
)


@dataclass
class PromptTemplate:
    name: str
    version: str
    task: str
    body: str
    source: str

    def render(self, **variables: object) -> str:
        missing = []

        def repl(match: re.Match) -> str:
            key = match.group(1)
            if key not in variables:
                missing.append(key)
                return match.group(0)
            return str(variables[key])

        rendered = _VAR_RE.sub(repl, self.body)
        if missing:
            raise KeyError(f"prompt {self.name!r} missing variables: {sorted(set(missing))}")
        return rendered


@dataclass
class SkillDoc:
    name: str
    domain: str
    description: str
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    risk_mode: str = "safe"
    requires_active_approval: bool = False
    version: str = "1.0.0"
    body: str = ""
    source: str = ""

    def tags(self) -> list[str]:
        return [*self.cwe, *self.owasp, self.domain]

    def to_markdown(self) -> str:
        cwe_s = ", ".join(self.cwe)
        owasp_s = ", ".join(self.owasp)
        approval = "true" if self.requires_active_approval else "false"
        return (
            "---\n"
            f"name: {self.name}\n"
            f"domain: {self.domain}\n"
            f"description: {self.description}\n"
            f"cwe: [{cwe_s}]\n"
            f"owasp: [{owasp_s}]\n"
            f"risk_mode: {self.risk_mode}\n"
            f"requires_active_approval: {approval}\n"
            f"version: {self.version}\n"
            "---\n\n"
            f"{self.body.strip()}\n"
        )


def _parse_frontmatter_value(raw: str) -> Any:
    val = raw.strip()
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [item.strip().strip("'\"") for item in inner.split(",") if item.strip()]
    return val.strip("'\"")


def _parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    meta: dict[str, Any] = {}
    body = text
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
        if end is not None:
            for line in lines[1:end]:
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or ":" not in stripped:
                    continue
                k, v = stripped.split(":", 1)
                meta[k.strip()] = _parse_frontmatter_value(v)
            body = "\n".join(lines[end + 1 :]).strip()
    return meta, body


def prompts_dir() -> Path:
    env = os.environ.get("OMBH_PROMPTS_DIR")
    if env:
        return Path(env)
    candidates = [
        Path(__file__).resolve().parent.parent / "prompts",
        Path.cwd() / "prompts",
        Path.cwd() / "ombh" / "prompts",
    ]
    for c in candidates:
        if c.is_dir():
            return c
    return candidates[0]


def load_prompt(name: str, directory: str | Path | None = None) -> PromptTemplate:
    base = Path(directory) if directory else prompts_dir()
    path = base / f"{name}.md"
    if not path.exists():
        raise FileNotFoundError(f"prompt file not found: {path}")
    text = path.read_text(encoding="utf-8")
    meta, body = _parse_frontmatter(text)
    return PromptTemplate(
        name=str(meta.get("name", name)),
        version=str(meta.get("version", "0")),
        task=str(meta.get("task", name)),
        body=body,
        source=str(path),
    )


def load_playbook(name: str, directory: str | Path | None = None) -> PromptTemplate:
    base = Path(directory) if directory else prompts_dir()
    return load_prompt(f"playbooks/{name}", base)


def _skill_files(directory: str | Path | None = None) -> list[Path]:
    base = Path(directory) if directory else prompts_dir()
    pb = base / "playbooks"
    if not pb.is_dir():
        return []
    return sorted(p for p in pb.glob("*/*.md") if p.is_file())


def _load_skill_file(path: Path) -> SkillDoc:
    text = path.read_text(encoding="utf-8")
    meta, body = _parse_frontmatter(text)
    cwe = meta.get("cwe", [])
    owasp = meta.get("owasp", [])
    return SkillDoc(
        name=str(meta.get("name", path.stem)),
        domain=str(meta.get("domain", path.parent.name)),
        description=str(meta.get("description", "")),
        cwe=[str(x) for x in cwe] if isinstance(cwe, list) else ([str(cwe)] if cwe else []),
        owasp=[str(x) for x in owasp] if isinstance(owasp, list) else ([str(owasp)] if owasp else []),
        risk_mode=str(meta.get("risk_mode", "safe")),
        requires_active_approval=bool(meta.get("requires_active_approval", False)),
        version=str(meta.get("version", "1.0.0")),
        body=body,
        source=str(path),
    )


def list_skills(
    domain: str | None = None,
    tag: str | None = None,
    directory: str | Path | None = None,
) -> list[SkillDoc]:
    skills = [_load_skill_file(p) for p in _skill_files(directory)]
    if domain:
        d = domain.strip().lower()
        skills = [s for s in skills if s.domain.lower() == d]
    if tag:
        t = tag.strip().lower()
        skills = [s for s in skills if any(t in x.lower() for x in s.tags())]
    return sorted(skills, key=lambda s: (s.domain, s.name))


def get_skill(name: str, directory: str | Path | None = None) -> SkillDoc:
    target = name.strip().lower()
    for s in list_skills(directory=directory):
        if s.name.lower() == target:
            return s
    raise FileNotFoundError(f"skill not found: {name}")


def route_skills(query: str, limit: int = 5, directory: str | Path | None = None) -> list[SkillDoc]:
    q_tokens = set(_TOKEN_RE.findall(query.lower()))
    if not q_tokens:
        return []
    scored: list[tuple[int, SkillDoc]] = []
    for s in list_skills(directory=directory):
        name_tokens = set(_TOKEN_RE.findall(s.name.lower()))
        domain_tokens = set(_TOKEN_RE.findall(s.domain.lower()))
        desc_tokens = set(_TOKEN_RE.findall(s.description.lower()))
        tag_tokens = set(_TOKEN_RE.findall(" ".join(s.cwe + s.owasp).lower()))
        score = (
            len(q_tokens & name_tokens) * 5
            + len(q_tokens & tag_tokens) * 4
            + len(q_tokens & domain_tokens) * 3
            + len(q_tokens & desc_tokens) * 2
        )
        if score > 0:
            scored.append((score, s))
    scored.sort(key=lambda item: (-item[0], item[1].domain, item[1].name))
    return [s for _, s in scored[: max(1, limit)]]


def validate_skills(directory: str | Path | None = None) -> dict[str, Any]:
    skills = list_skills(directory=directory)
    errors: list[str] = []
    seen: dict[str, str] = {}
    domains: dict[str, int] = defaultdict(int)
    for s in skills:
        domains[s.domain] += 1
        if not s.name:
            errors.append(f"{s.source}: missing name")
        elif s.name in seen:
            errors.append(f"{s.source}: duplicate skill name {s.name!r} (also in {seen[s.name]})")
        else:
            seen[s.name] = s.source
        if not s.domain:
            errors.append(f"{s.source}: missing domain")
        if not s.description:
            errors.append(f"{s.source}: missing description")
        if s.risk_mode not in ("safe", "active"):
            errors.append(f"{s.source}: invalid risk_mode {s.risk_mode!r}")
        for c in s.cwe:
            if not _CWE_RE.match(c):
                errors.append(f"{s.source}: invalid CWE tag {c!r}")
        for o in s.owasp:
            if not _OWASP_RE.match(o):
                errors.append(f"{s.source}: invalid OWASP tag {o!r}")
        for section in REQUIRED_SKILL_SECTIONS:
            if section not in s.body:
                errors.append(f"{s.source}: missing required section {section!r}")
    return {
        "ok": len(errors) == 0,
        "count": len(skills),
        "domains": dict(sorted(domains.items())),
        "errors": errors,
    }


def export_skills(
    out_dir: str | Path,
    target: str = "all",
    directory: str | Path | None = None,
) -> dict[str, Any]:
    """Export all structured skills as SKILL.md bundles with atomic staging and rollback."""
    if target == "all":
        targets = list(SUPPORTED_EXPORT_TARGETS)
    elif target in SUPPORTED_EXPORT_TARGETS:
        targets = [target]
    else:
        raise ValueError(f"unsupported export target: {target!r}. Expected one of: all, {', '.join(SUPPORTED_EXPORT_TARGETS)}")

    skills = list_skills(directory=directory)
    out_path = Path(out_dir)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".ombh-skills-export-", dir=out_path.parent))
    backup: Path | None = None
    try:
        exported_count = 0
        for tgt in targets:
            tgt_root = staging / tgt / "skills"
            tgt_root.mkdir(parents=True, exist_ok=True)
            for s in skills:
                sdir = tgt_root / s.name
                sdir.mkdir(parents=True, exist_ok=True)
                (sdir / "SKILL.md").write_text(s.to_markdown(), encoding="utf-8")
                exported_count += 1
        if out_path.exists():
            backup = Path(tempfile.mkdtemp(prefix=".ombh-skills-bak-", dir=out_path.parent))
            backup_target = backup / "prev"
            shutil.move(str(out_path), str(backup_target))
        shutil.move(str(staging), str(out_path))
        if backup and backup.exists():
            shutil.rmtree(backup, ignore_errors=True)
        return {"ok": True, "targets": targets, "skills": len(skills), "files_written": exported_count, "out": str(out_path)}
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        if backup and (backup / "prev").exists() and not out_path.exists():
            shutil.move(str(backup / "prev"), str(out_path))
        if backup and backup.exists():
            shutil.rmtree(backup, ignore_errors=True)
        raise


def generate_catalog_markdown(directory: str | Path | None = None) -> str:
    skills = list_skills(directory=directory)
    by_domain: dict[str, list[SkillDoc]] = defaultdict(list)
    for s in skills:
        by_domain[s.domain].append(s)
    lines = [
        "# OmniBugHunter Skill Catalog",
        "",
        f"Total structured defensive AppSec skills: **{len(skills)}** across **{len(by_domain)}** domains.",
        "",
        "| Domain | Count |",
        "|---|---|",
    ]
    for dom in sorted(by_domain):
        lines.append(f"| `{dom}` | {len(by_domain[dom])} |")
    lines.append("")
    for dom in sorted(by_domain):
        lines.append(f"## `{dom}`")
        lines.append("")
        lines.append("| Skill | Description | CWE | OWASP |")
        lines.append("|---|---|---|---|")
        for s in by_domain[dom]:
            cwe = ", ".join(s.cwe) or "-"
            owasp = ", ".join(s.owasp) or "-"
            lines.append(f"| `{s.name}` | {s.description} | {cwe} | {owasp} |")
        lines.append("")
    return "\n".join(lines).strip() + "\n"
