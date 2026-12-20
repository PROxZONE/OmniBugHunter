"""Skill loader and skills directory resolution.

Directory precedence: explicit argument > ``--skills-dir`` > ``OMBH_SKILLS_DIR`` >
``$XDG_CONFIG_HOME/ombh/config.json`` (``skills_dir``) > bundled playbooks.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .schema import Skill, read_skill_file

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PLAYBOOKS_DIR = PACKAGE_ROOT / "playbooks"


class SkillLoadError(RuntimeError):
    """Raised when the corpus cannot be loaded strictly."""


@dataclass
class LoadedCorpus:
    root: Path
    skills: list[Skill] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def by_id(self) -> dict[str, Skill]:
        return {skill.id: skill for skill in self.skills}

    def domains(self) -> dict[str, list[Skill]]:
        grouped: dict[str, list[Skill]] = {}
        for skill in self.skills:
            grouped.setdefault(skill.domain, []).append(skill)
        return grouped


def skill_files(root: Path) -> list[tuple[Path, str]]:
    """Return (file, domain_dir_name) pairs sorted by domain then filename."""
    if not root.is_dir():
        return []
    pairs: list[tuple[Path, str]] = []
    for domain_dir in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith((".", "_"))):
        for md in sorted(domain_dir.glob("*.md")):
            pairs.append((md, domain_dir.name))
    return pairs


def load_skills(root: str | Path | None = None, *, strict: bool = False) -> LoadedCorpus:
    base = Path(root).expanduser() if root is not None else DEFAULT_PLAYBOOKS_DIR
    corpus = LoadedCorpus(root=base)
    seen: dict[str, Path] = {}
    for path, domain_dir in skill_files(base):
        skill, errors = read_skill_file(path, domain_dir=domain_dir)
        if errors:
            corpus.errors.extend(errors)
            continue
        assert skill is not None
        if skill.id in seen:
            corpus.errors.append(f"{path}: duplicate skill id {skill.id!r} (also in {seen[skill.id]})")
            continue
        seen[skill.id] = path
        skill = Skill(**{**skill.__dict__, "path": str(path.relative_to(base).as_posix())})
        corpus.skills.append(skill)
        corpus.sources.append(str(path))
    if strict and corpus.errors:
        raise SkillLoadError("; ".join(corpus.errors[:5]))
    return corpus


def find_skill(skill_id: str, root: str | Path | None = None) -> Skill | None:
    for skill in load_skills(root).skills:
        if skill.id == skill_id:
            return skill
    return None


def config_path() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    return base / "ombh" / "config.json"


def resolve_skills_dir(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    env = os.environ.get("OMBH_SKILLS_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    cfg = config_path()
    if cfg.is_file():
        try:
            data = json.loads(cfg.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        value = data.get("skills_dir") if isinstance(data, dict) else None
        if isinstance(value, str) and value.strip():
            candidate = Path(value).expanduser()
            if not candidate.is_absolute():
                candidate = cfg.parent / candidate
            return candidate
    return DEFAULT_PLAYBOOKS_DIR
