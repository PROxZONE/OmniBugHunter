"""Multi-harness exporter compiling validated skills into harness-specific SKILL.md files.

Supported harnesses and default target layouts under ``--out``:

* claude       -> .claude/skills/<skill-id>/SKILL.md
* codex        -> .agents/skills/<skill-id>/SKILL.md
* opencode     -> .opencode/skills/<skill-id>/SKILL.md
* hermes       -> .hermes/skills/<domain-slug>/<skill-id>/SKILL.md
* antigravity  -> .agents/skills/<skill-id>/SKILL.md

All outputs follow the Agent Skills front matter (name, description, license, metadata);
Hermes additionally gets the nested ``metadata.hermes`` block.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .schema import Skill
from .store import content_hash, write_plan

MAX_DESCRIPTION = 1024
SAFE_TOOL_NOTE = "> Exported by OmniBugHunter. Defensive guidance only; test only systems you are authorized to assess."


@dataclass(frozen=True)
class Harness:
    name: str
    label: str
    directory: str
    layout: str = "flat"
    description: str = ""


HARNESSES: dict[str, Harness] = {
    "claude": Harness(
        "claude",
        "Claude Code",
        ".claude/skills",
        "flat",
        "Agent Skills under .claude/skills/<id>/SKILL.md",
    ),
    "codex": Harness(
        "codex",
        "Codex",
        ".agents/skills",
        "flat",
        "Agent Skills under .agents/skills/<id>/SKILL.md",
    ),
    "opencode": Harness(
        "opencode",
        "OpenCode",
        ".opencode/skills",
        "flat",
        "Agent Skills under .opencode/skills/<id>/SKILL.md",
    ),
    "hermes": Harness(
        "hermes",
        "Hermes",
        ".hermes/skills",
        "categorized",
        "Agent Skills under .hermes/skills/<domain>/<id>/SKILL.md",
    ),
    "antigravity": Harness(
        "antigravity",
        "AntiGravity",
        ".agents/skills",
        "flat",
        "Agent Skills under .agents/skills/<id>/SKILL.md",
    ),
}

HARNESS_ORDER = ("claude", "codex", "opencode", "hermes", "antigravity")


def harness_names() -> list[str]:
    return list(HARNESS_ORDER)


def parse_harnesses(spec: str) -> list[str]:
    raw = [part.strip().lower() for part in spec.split(",") if part.strip()]
    if not raw:
        raise ValueError(f"no harness specified; choose from: {', '.join(HARNESS_ORDER)} or 'all'")
    if "all" in raw:
        return list(HARNESS_ORDER)
    unknown = [name for name in raw if name not in HARNESSES]
    if unknown:
        raise ValueError(f"unknown harness(es): {', '.join(unknown)}; choose from: {', '.join(HARNESS_ORDER)}")
    return list(dict.fromkeys(raw))


def _q(value: object) -> str:
    return json.dumps(str(value), ensure_ascii=False)


def export_description(skill: Skill) -> str:
    triggers = ", ".join(skill.triggers[:4])
    text = f"{skill.description} Defensive guidance for {skill.domain}; use when working on: {triggers}."
    text = " ".join(text.split())
    if len(text) > MAX_DESCRIPTION:
        text = text[: MAX_DESCRIPTION - 3].rstrip() + "..."
    return text


def target_path(skill: Skill, harness: Harness) -> str:
    if harness.layout == "categorized":
        return f"{harness.directory}/{skill.domain_slug}/{skill.id}/SKILL.md"
    return f"{harness.directory}/{skill.id}/SKILL.md"


def _export_body(skill: Skill, harness: Harness) -> str:
    lines = skill.body.strip().splitlines()
    if lines and lines[0].startswith("# "):
        lines = [lines[0], "", SAFE_TOOL_NOTE] + lines[1:]
    else:
        lines = [f"# {skill.name}", "", SAFE_TOOL_NOTE] + lines
    return "\n".join(lines).rstrip() + "\n"


def _standard_front_matter(skill: Skill) -> list[str]:
    front = [
        "---",
        f"name: {_q(skill.id)}",
        f"description: {_q(export_description(skill))}",
        "license: MIT",
        "metadata:",
        f"  version: {_q(skill.version)}",
        f"  domain: {_q(skill.domain)}",
        f"  domain_slug: {_q(skill.domain_slug)}",
        f"  severity: {_q(skill.severity)}",
        f"  cwe: {_q(', '.join(skill.cwe))}",
        f"  owasp: {_q(', '.join(skill.owasp))}",
        f"  tags: {_q(', '.join(skill.tags))}",
        f"  source: {_q(f'playbooks/{skill.path or skill.id}')}",
        "---",
    ]
    return front


def _hermes_front_matter(skill: Skill, siblings: Iterable[str]) -> list[str]:
    related = [sid for sid in siblings if sid != skill.id][:5]
    front = [
        "---",
        f"name: {_q(skill.id)}",
        f"description: {_q(export_description(skill))}",
        f"version: {_q(f'{skill.version}.0.0')}",
        "license: MIT",
        "metadata:",
        f"  domain: {_q(skill.domain)}",
        f"  severity: {_q(skill.severity)}",
        f"  cwe: {_q(', '.join(skill.cwe))}",
        f"  owasp: {_q(', '.join(skill.owasp))}",
        "  hermes:",
        f"    category: {_q(skill.domain)}",
        "    tags: [" + ", ".join(_q(tag) for tag in skill.tags) + "]",
        "    related_skills: [" + ", ".join(_q(rid) for rid in related) + "]",
        "---",
    ]
    return front


def render_skill(skill: Skill, harness_name: str, *, siblings: Iterable[str] = ()) -> str:
    harness = HARNESSES[harness_name]
    if harness.name == "hermes":
        front = _hermes_front_matter(skill, siblings)
    else:
        front = _standard_front_matter(skill)
    return "\n".join(front) + "\n\n" + _export_body(skill, harness)


def build_exports(
    skills: list[Skill],
    harnesses: list[str],
    out_dir: str | Path,
    *,
    domain: str | None = None,
    ids: list[str] | None = None,
) -> tuple[dict[str, str], list[dict[str, object]]]:
    out = Path(out_dir)
    selected = sorted(skills, key=lambda s: s.id)
    if domain:
        wanted = domain.strip().lower()
        selected = [s for s in selected if s.domain.lower() == wanted or s.domain_slug == wanted]
    if ids:
        wanted_ids = {i.strip() for i in ids if i.strip()}
        missing = sorted(wanted_ids - {s.id for s in selected})
        if missing:
            raise ValueError(f"unknown skill id(s): {', '.join(missing)}")
        selected = [s for s in selected if s.id in wanted_ids]
    by_domain: dict[str, list[str]] = {}
    for skill in selected:
        by_domain.setdefault(skill.domain, []).append(skill.id)
    files: dict[str, str] = {}
    entries: list[dict[str, object]] = []
    for harness_name in harnesses:
        harness = HARNESSES[harness_name]
        for skill in selected:
            rel = target_path(skill, harness)
            content = render_skill(skill, harness_name, siblings=by_domain.get(skill.domain, []))
            existing = files.get(rel)
            if existing is not None and existing != content:
                raise ValueError(f"conflicting content for shared target {rel}")
            files[rel] = content
            entries.append(
                {
                    "harness": harness_name,
                    "label": harness.label,
                    "skill_id": skill.id,
                    "domain": skill.domain,
                    "path": rel,
                    "abs_path": str(out / rel),
                    "sha256": content_hash(content),
                }
            )
    return files, entries


def export_preview(
    skills: list[Skill],
    harnesses: list[str],
    out_dir: str | Path,
    *,
    domain: str | None = None,
    ids: list[str] | None = None,
) -> list[dict[str, object]]:
    out = Path(out_dir)
    files, entries = build_exports(skills, harnesses, out, domain=domain, ids=ids)
    statuses: dict[str, str] = {}
    for rel, content in files.items():
        target = out / rel
        if not target.is_file():
            statuses[rel] = "new"
        else:
            try:
                current = target.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                current = None
            statuses[rel] = "unchanged" if current == content else "update"
    for entry in entries:
        entry["status"] = statuses[str(entry["path"])]
    return entries


def export_skills(
    skills: list[Skill],
    harnesses: list[str],
    out_dir: str | Path,
    *,
    domain: str | None = None,
    ids: list[str] | None = None,
    dry_run: bool = False,
    backup: bool = True,
) -> dict[str, object]:
    out = Path(out_dir)
    files, entries = build_exports(skills, harnesses, out, domain=domain, ids=ids)
    result = write_plan(out, files, backup=backup, dry_run=dry_run)
    written = set(result.get("written", []))
    would = set(result.get("would_write", []))
    unchanged = set(result.get("unchanged", []))
    for entry in entries:
        rel = str(entry["path"])
        if dry_run:
            entry["status"] = "new" if rel in would and not (out / rel).is_file() else "update" if rel in would else "unchanged"
        else:
            entry["status"] = "written" if rel in written else "unchanged" if rel in unchanged else "skipped"
    result["entries"] = entries
    result["harnesses"] = list(harnesses)
    result["skill_count"] = len({entry["skill_id"] for entry in entries})
    return result
