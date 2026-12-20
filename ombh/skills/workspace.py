"""Skills workspace initialization (``ombh skills init``)."""

from __future__ import annotations

import json
from pathlib import Path

from .loader import DEFAULT_PLAYBOOKS_DIR, load_skills
from .store import atomic_write_text, write_plan
from .validator import EXPECTED_DOMAINS, validate_directory

WORKSPACE_MANIFEST = "skills-workspace.json"


class WorkspaceError(RuntimeError):
    """Raised when a workspace cannot be initialized safely."""


def init_workspace(
    dest: str | Path,
    *,
    empty: bool = False,
    force: bool = False,
    dry_run: bool = False,
    source: str | Path | None = None,
) -> dict[str, object]:
    root = Path(dest).expanduser()
    src = Path(source).expanduser() if source is not None else DEFAULT_PLAYBOOKS_DIR
    playbooks_dir = root / "playbooks"
    existing_skills = sorted(playbooks_dir.glob("*/*.md")) if playbooks_dir.is_dir() else []
    if existing_skills and not force:
        raise WorkspaceError(
            f"{playbooks_dir} already contains {len(existing_skills)} skill file(s); pass --force to overwrite "
            "(existing files are backed up under .ombh-backups first)"
        )
    files: dict[str, str] = {}
    skill_count = 0
    if not empty:
        corpus = load_skills(src)
        report = validate_directory(src)
        if not report.ok:
            first = report.errors[0] if report.errors else "validation failed"
            raise WorkspaceError(f"source skills failed validation: {first}")
        for skill in corpus.skills:
            rel = f"playbooks/{skill.path}"
            files[rel] = (src / str(skill.path)).read_text(encoding="utf-8")
            skill_count += 1
        manifest_path = src / "manifest.json"
        if manifest_path.is_file():
            files["playbooks/manifest.json"] = manifest_path.read_text(encoding="utf-8")
    else:
        files["playbooks/manifest.json"] = json.dumps(
            {"schema": 1, "counts": {"domains": len(EXPECTED_DOMAINS), "per_domain": 0, "total": 0}, "files": {}},
            indent=2,
            sort_keys=True,
        ) + "\n"
    workspace_meta = {
        "schema": 1,
        "kind": "ombh-skills-workspace",
        "playbooks_dir": "playbooks",
        "domains": list(EXPECTED_DOMAINS),
        "skill_count": skill_count,
        "layout": "playbooks/<Domain>/<skill>.md",
    }
    files[WORKSPACE_MANIFEST] = json.dumps(workspace_meta, indent=2, sort_keys=True) + "\n"
    dirs = [str(playbooks_dir / domain) for domain in EXPECTED_DOMAINS]
    if dry_run:
        existing_unchanged = 0
        would_write = 0
        for rel, content in files.items():
            target = root / rel
            if target.is_file() and target.read_text(encoding="utf-8") == content:
                existing_unchanged += 1
            else:
                would_write += 1
        return {
            "root": str(root),
            "playbooks_dir": str(playbooks_dir),
            "skill_count": skill_count,
            "dry_run": True,
            "would_write_count": would_write,
            "unchanged_count": existing_unchanged,
            "dirs": dirs,
            "files": sorted(files),
        }
    root.mkdir(parents=True, exist_ok=True)
    if empty:
        for domain in EXPECTED_DOMAINS:
            (playbooks_dir / domain).mkdir(parents=True, exist_ok=True)
        atomic_write_text(root / WORKSPACE_MANIFEST, files.pop(WORKSPACE_MANIFEST))
        atomic_write_text(playbooks_dir / "manifest.json", files.pop("playbooks/manifest.json"))
        result = {
            "root": str(root),
            "playbooks_dir": str(playbooks_dir),
            "skill_count": 0,
            "dry_run": False,
            "written": [WORKSPACE_MANIFEST, "playbooks/manifest.json"],
            "backup_id": None,
            "dirs": dirs,
        }
        return result
    plan = write_plan(root, files, backup=True, dry_run=False)
    return {
        "root": str(root),
        "playbooks_dir": str(playbooks_dir),
        "skill_count": skill_count,
        "dry_run": False,
        "written": plan["written"],
        "unchanged": plan["unchanged"],
        "backup_id": plan["backup_id"],
        "dirs": dirs,
    }
