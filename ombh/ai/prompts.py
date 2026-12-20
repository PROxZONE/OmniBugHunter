"""Versioned prompt files: markdown with simple front matter and {{variable}} placeholders."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")
_LIST_KEYS = {"cwe", "owasp", "tags", "bug_classes"}

PLAYBOOK_SCHEMA_SECTIONS = (
    "Overview",
    "Checklist",
    "CWE / OWASP Mapping",
    "Safe Verification Criteria",
    "Evidence Redaction Checklist",
    "Severity Rubric",
    "Remediation Guidance",
)


def _parse_value(raw: str):
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        inner = raw[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\") if raw[0] == '"' else inner.replace("''", "'")
    return raw


def _parse_list(raw: str) -> tuple[str, ...]:
    raw = raw.strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    items = []
    for part in raw.split(","):
        part = part.strip()
        if part:
            items.append(str(_parse_value(part)))
    return tuple(items)


def parse_front_matter(text: str) -> tuple[dict[str, object], str]:
    """Parse a simple YAML front matter block.

    Scalars are returned as strings; list keys (cwe, owasp, tags, bug_classes) are parsed
    from inline ``[a, b]`` or comma-separated values into tuples.
    """
    meta: dict[str, object] = {}
    body = text
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
        if end is not None:
            for line in lines[1:end]:
                if ":" not in line or line.lstrip().startswith("#"):
                    continue
                k, v = line.split(":", 1)
                key = k.strip()
                meta[key] = _parse_list(v) if key in _LIST_KEYS else _parse_value(v)
            body = "\n".join(lines[end + 1 :]).strip()
    return meta, body


def _as_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, tuple):
        return value
    if isinstance(value, list):
        return tuple(str(v) for v in value)
    if isinstance(value, str) and value.strip():
        return _parse_list(value)
    return ()


def _as_str(value: object, default: str = "") -> str:
    if isinstance(value, tuple):
        return ", ".join(value)
    return str(value) if value is not None else default


@dataclass
class PromptTemplate:
    name: str
    version: str
    task: str
    body: str
    source: str
    description: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)
    cwe: tuple[str, ...] = field(default_factory=tuple)
    owasp: tuple[str, ...] = field(default_factory=tuple)
    bug_classes: tuple[str, ...] = field(default_factory=tuple)
    safe_testing: str = ""
    remediation_focus: str = ""
    meta: dict[str, object] = field(default_factory=dict)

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

    def matches(self, tag: str | None = None, bug_class: str | None = None) -> bool:
        if tag:
            wanted = tag.strip().lower()
            if wanted not in {t.lower() for t in self.tags} and wanted != self.name.lower():
                return False
        if bug_class:
            cls = bug_class.strip().lower()
            patterns = [p.lower() for p in self.bug_classes] or [f"{self.name.lower()}.*"]
            if not any(fnmatch.fnmatch(cls, pat) or cls == pat for pat in patterns):
                return False
        return True

    def meta_dict(self) -> dict[str, object]:
        """Structured metadata used by the skill exporter and documentation."""
        return {
            "name": self.name,
            "version": self.version,
            "task": self.task,
            "description": self.description,
            **self.meta,
        }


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


def _load(path: Path, fallback_name: str) -> PromptTemplate:
    text = path.read_text()
    meta, body = parse_front_matter(text)
    return PromptTemplate(
        name=_as_str(meta.get("name"), fallback_name),
        version=_as_str(meta.get("version"), "0"),
        task=_as_str(meta.get("task"), fallback_name),
        body=body,
        source=str(path),
        description=_as_str(meta.get("description")),
        tags=_as_tuple(meta.get("tags")),
        cwe=_as_tuple(meta.get("cwe")),
        owasp=_as_tuple(meta.get("owasp")),
        bug_classes=_as_tuple(meta.get("bug_classes")),
        safe_testing=_as_str(meta.get("safe_testing")),
        remediation_focus=_as_str(meta.get("remediation_focus")),
        meta=meta,
    )


def load_prompt(name: str, directory: str | Path | None = None) -> PromptTemplate:
    base = Path(directory) if directory else prompts_dir()
    path = base / f"{name}.md"
    if not path.exists():
        raise FileNotFoundError(f"prompt file not found: {path}")
    return _load(path, name)


def load_playbook(name: str, directory: str | Path | None = None) -> PromptTemplate:
    base = Path(directory) if directory else prompts_dir()
    return load_prompt(f"playbooks/{name}", base)


def list_playbooks(directory: str | Path | None = None) -> list[PromptTemplate]:
    base = Path(directory) if directory else prompts_dir()
    folder = base / "playbooks"
    if not folder.is_dir():
        return []
    return [_load(p, p.stem) for p in sorted(folder.glob("*.md"))]


def filter_playbooks(
    tag: str | None = None,
    bug_class: str | None = None,
    directory: str | Path | None = None,
) -> list[PromptTemplate]:
    """Return playbooks matching a tag and/or a bug class (glob patterns such as ``injection.*``)."""
    return [p for p in list_playbooks(directory) if p.matches(tag=tag, bug_class=bug_class)]
