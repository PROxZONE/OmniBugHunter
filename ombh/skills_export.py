"""Export bundled playbooks as portable Agent Skills (``SKILL.md``) bundles.

The generated bundles follow the Agent Skills specification (name, description, license
and a string-valued metadata map), which Claude Code, Codex CLI, OpenCode and
AntiGravity all load from their skills directories.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .ai.prompts import PromptTemplate, list_playbooks

SKILL_NAME_PREFIX = "ombh-"
SKILL_FILENAME = "SKILL.md"
_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
MAX_NAME = 64
MAX_DESCRIPTION = 1024


def skill_name(playbook_name: str) -> str:
    return f"{SKILL_NAME_PREFIX}{playbook_name}"


def _q(value: object) -> str:
    """Double-quoted YAML scalar; JSON string escapes are valid YAML."""
    return json.dumps(str(value), ensure_ascii=False)


def metadata_for(playbook: PromptTemplate) -> dict[str, str]:
    return {
        "cwe": ", ".join(playbook.cwe),
        "owasp": ", ".join(playbook.owasp),
        "tags": ", ".join(playbook.tags),
        "bug_classes": ", ".join(playbook.bug_classes),
        "safe_testing": playbook.safe_testing,
        "remediation_focus": playbook.remediation_focus,
        "playbook_version": playbook.version,
        "source": f"ombh/prompts/playbooks/{playbook.name}.md",
    }


def render_skill(playbook: PromptTemplate) -> str:
    lines = [
        "---",
        f"name: {skill_name(playbook.name)}",
        f"description: {_q(playbook.description)}",
        "license: MIT",
        "metadata:",
    ]
    for key, value in metadata_for(playbook).items():
        lines.append(f"  {key}: {_q(value)}")
    lines.append("---")
    lines.append("")
    lines.append(f"# {playbook.name} playbook (OmniBugHunter)")
    lines.append("")
    lines.append(
        f"> Generated from `ombh/prompts/playbooks/{playbook.name}.md` (version {playbook.version}) "
        "by `ombh export-skills`. Do not edit by hand."
    )
    lines.append("")
    lines.append(playbook.body)
    lines.append("")
    return "\n".join(lines)


def parse_skill_front_matter(text: str) -> tuple[dict[str, object], str]:
    """Parse the SKILL.md front matter written by :func:`render_skill`."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("missing opening front matter marker")
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        raise ValueError("missing closing front matter marker")
    meta: dict[str, object] = {}
    metadata: dict[str, str] = {}
    in_metadata = False
    for line in lines[1:end]:
        if not line.strip():
            continue
        if line.startswith("  ") and in_metadata:
            k, v = line.strip().split(":", 1)
            metadata[k.strip()] = json.loads(v.strip())
            continue
        in_metadata = False
        k, v = line.split(":", 1)
        key = k.strip()
        value = v.strip()
        if key == "metadata":
            in_metadata = True
            meta["metadata"] = metadata
            continue
        meta[key] = json.loads(value) if value.startswith('"') else value
    return meta, "\n".join(lines[end + 1 :]).strip()


def validate_skill_text(text: str) -> list[str]:
    problems: list[str] = []
    try:
        meta, body = parse_skill_front_matter(text)
    except (ValueError, json.JSONDecodeError) as exc:
        return [f"invalid front matter: {exc}"]
    name = str(meta.get("name", ""))
    description = str(meta.get("description", ""))
    if not _NAME_RE.match(name) or len(name) > MAX_NAME:
        problems.append(f"invalid skill name: {name!r}")
    if not description or len(description) > MAX_DESCRIPTION:
        problems.append("description must be 1-1024 characters")
    metadata = meta.get("metadata")
    if not isinstance(metadata, dict) or not metadata:
        problems.append("metadata map is missing")
    elif not all(isinstance(k, str) and isinstance(v, str) for k, v in metadata.items()):
        problems.append("metadata values must be strings")
    if not body:
        problems.append("skill body is empty")
    return problems


def export_skills(out_dir: str | Path, names: list[str] | None = None) -> list[Path]:
    playbooks = list_playbooks()
    if names:
        wanted = [n.strip() for n in names if n.strip()]
        by_name = {p.name: p for p in playbooks}
        unknown = [n for n in wanted if n not in by_name]
        if unknown:
            raise ValueError(f"unknown playbooks: {unknown}. Available: {sorted(by_name)}")
        playbooks = [by_name[n] for n in wanted]
    written: list[Path] = []
    base = Path(out_dir)
    for pb in playbooks:
        target = base / skill_name(pb.name) / SKILL_FILENAME
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render_skill(pb), encoding="utf-8")
        written.append(target)
    return written


def check_skills(out_dir: str | Path, names: list[str] | None = None) -> list[str]:
    """Return a list of differences between the directory and the bundled playbooks."""
    playbooks = list_playbooks()
    if names:
        wanted = [n.strip() for n in names if n.strip()]
        by_name = {p.name: p for p in playbooks}
        playbooks = [by_name[n] for n in wanted if n in by_name]
    problems: list[str] = []
    base = Path(out_dir)
    for pb in playbooks:
        target = base / skill_name(pb.name) / SKILL_FILENAME
        if not target.exists():
            problems.append(f"missing: {target}")
            continue
        text = target.read_text(encoding="utf-8")
        if text != render_skill(pb):
            problems.append(f"out of date: {target}")
        problems.extend(f"{target}: {p}" for p in validate_skill_text(text))
    return problems
