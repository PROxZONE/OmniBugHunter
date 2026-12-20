"""Strict zero-dependency schema, YAML front matter parser and Skill model.

Only the YAML subset used by skill front matter is accepted: plain or quoted
scalars, inline lists and block lists. Unknown keys, tabs, duplicate keys,
nested mappings and missing required sections are rejected.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")

SCALAR_FIELDS = ("id", "name", "domain", "version", "severity", "description", "safe_testing")
LIST_FIELDS = ("cwe", "owasp", "tags", "triggers", "references")
ALLOWED_FIELDS = frozenset(SCALAR_FIELDS + LIST_FIELDS)

REQUIRED_SECTIONS = (
    "Overview",
    "When to Use",
    "Detection Checklist",
    "Safe Verification",
    "Evidence and Redaction",
    "Severity Rubric",
    "Remediation",
    "CWE and OWASP Mapping",
)

ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
CWE_RE = re.compile(r"^CWE-[0-9]+$")
OWASP_RE = re.compile(r"^A(?:0[1-9]|10):2021$")
TAG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
URL_RE = re.compile(r"^https://[^\s]+$")
MAX_ID = 64


class FrontMatterError(ValueError):
    """Raised when front matter cannot be parsed with the strict subset."""


@dataclass(frozen=True)
class Skill:
    id: str
    name: str
    domain: str
    domain_slug: str
    version: int
    severity: str
    description: str
    cwe: tuple[str, ...]
    owasp: tuple[str, ...]
    tags: tuple[str, ...]
    triggers: tuple[str, ...]
    safe_testing: str
    references: tuple[str, ...]
    body: str
    path: str | None = None

    def frontmatter(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "domain": self.domain,
            "version": self.version,
            "severity": self.severity,
            "description": self.description,
            "cwe": list(self.cwe),
            "owasp": list(self.owasp),
            "tags": list(self.tags),
            "triggers": list(self.triggers),
            "safe_testing": self.safe_testing,
            "references": list(self.references),
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.frontmatter()
        data["domain_slug"] = self.domain_slug
        data["path"] = self.path
        return data


def domain_slug(domain: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "-", domain).lower()


def _parse_quoted(raw: str) -> str:
    if raw.startswith('"'):
        try:
            value = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise FrontMatterError(f"invalid double-quoted scalar: {exc}") from exc
        if not isinstance(value, str):
            raise FrontMatterError("quoted scalar must be a string")
        return value
    if not raw.endswith("'"):
        raise FrontMatterError("unterminated single-quoted scalar")
    return raw[1:-1].replace("''", "'")


def _parse_inline_list(raw: str) -> list[str]:
    if not raw.endswith("]"):
        raise FrontMatterError("unterminated inline list")
    inner = raw[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in inner:
        if quote == '"':
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
            continue
        if quote == "'":
            buf.append(ch)
            if ch == "'":
                quote = None
            continue
        if ch == '"':
            quote = '"'
            buf.append(ch)
        elif ch == "'":
            quote = "'"
            buf.append(ch)
        elif ch == ",":
            items.append(_parse_item("".join(buf)))
            buf = []
        elif ch in "[]{}":
            raise FrontMatterError("nested collections are not supported")
        else:
            buf.append(ch)
    if quote is not None:
        raise FrontMatterError("unterminated quote in inline list")
    items.append(_parse_item("".join(buf)))
    return items


def _parse_item(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise FrontMatterError("empty item in inline list")
    if value[0] in "\"'":
        return _parse_quoted(value)
    return value


def _parse_scalar(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise FrontMatterError("empty scalar value")
    if value[0] in "\"'":
        return _parse_quoted(value)
    if value[0] in "[{":
        raise FrontMatterError("scalar field cannot be a collection")
    return value


def parse_front_matter(text: str) -> tuple[dict[str, Any], str]:
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise FrontMatterError("missing opening front matter marker '---'")
    try:
        end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration as exc:
        raise FrontMatterError("missing closing front matter marker '---'") from exc
    fm_lines = lines[1:end]
    body = "\n".join(lines[end + 1 :]).strip("\n")
    data: dict[str, Any] = {}
    current_key: str | None = None
    expect_list = False
    for offset, line in enumerate(fm_lines, start=2):
        if "\t" in line:
            raise FrontMatterError(f"line {offset}: tabs are not allowed in front matter")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith(" "):
            if current_key is None or not expect_list:
                raise FrontMatterError(f"line {offset}: unexpected indented line")
            stripped = line.strip()
            if not stripped.startswith("- ") or len(stripped) < 3:
                raise FrontMatterError(f"line {offset}: block list items must look like '- value'")
            item = _parse_item(stripped[2:])
            data[current_key].append(item)
            continue
        if ":" not in line:
            raise FrontMatterError(f"line {offset}: expected 'key: value'")
        key, _, rest = line.partition(":")
        key = key.strip()
        if not key or not re.fullmatch(r"[a-z_]+", key):
            raise FrontMatterError(f"line {offset}: invalid key {key!r}")
        if key in data:
            raise FrontMatterError(f"line {offset}: duplicate key {key!r}")
        if key not in ALLOWED_FIELDS:
            raise FrontMatterError(f"line {offset}: unknown key {key!r}")
        rest = rest.strip()
        current_key = key
        if rest == "":
            if key in SCALAR_FIELDS:
                raise FrontMatterError(f"line {offset}: scalar key {key!r} needs a value")
            data[key] = []
            expect_list = True
        elif rest.startswith("["):
            if key in SCALAR_FIELDS:
                raise FrontMatterError(f"line {offset}: scalar key {key!r} cannot be a list")
            data[key] = _parse_inline_list(rest)
            expect_list = False
        else:
            if key in LIST_FIELDS:
                raise FrontMatterError(f"line {offset}: list key {key!r} needs a list value")
            data[key] = _parse_scalar(rest)
            expect_list = False
    return data, body


def parse_sections(body: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    current: str | None = None
    buf: list[str] = []
    for line in body.splitlines():
        if line.startswith("## "):
            if current is not None:
                sections[current] = "\n".join(buf).strip()
            current = line[3:].strip()
            buf = []
        elif current is not None:
            buf.append(line)
    if current is not None:
        sections[current] = "\n".join(buf).strip()
    return sections


def _check_list(
    errors: list[str],
    data: dict[str, Any],
    key: str,
    *,
    min_items: int,
    max_items: int,
    item_check,
    item_desc: str,
) -> None:
    value = data.get(key)
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        errors.append(f"{key}: must be a list of strings")
        return
    if not (min_items <= len(value) <= max_items):
        errors.append(f"{key}: expected {min_items}-{max_items} items, got {len(value)}")
    if len(set(value)) != len(value):
        errors.append(f"{key}: duplicate entries are not allowed")
    for item in value:
        if not item_check(item):
            errors.append(f"{key}: invalid entry {item!r} (expected {item_desc})")


def validate_skill_data(
    data: dict[str, Any],
    body: str,
    *,
    path: str | None = None,
    domain_dir: str | None = None,
    file_stem: str | None = None,
) -> list[str]:
    errors: list[str] = []
    missing = [k for k in ALLOWED_FIELDS if k not in data]
    extra = [k for k in data if k not in ALLOWED_FIELDS]
    if missing:
        errors.append(f"missing front matter field(s): {', '.join(sorted(missing))}")
    if extra:
        errors.append(f"unknown front matter field(s): {', '.join(sorted(extra))}")
    if missing:
        return errors

    for key in SCALAR_FIELDS:
        if not isinstance(data.get(key), str):
            errors.append(f"{key}: must be a string")
    for key in LIST_FIELDS:
        if not isinstance(data.get(key), list):
            errors.append(f"{key}: must be a list")
    if any(e.startswith(("id:", "name:", "domain:", "version:", "severity:", "description:", "safe_testing:", "cwe:", "owasp:", "tags:", "triggers:", "references:")) for e in errors):
        return errors

    skill_id = data["id"]
    if not ID_RE.fullmatch(skill_id) or len(skill_id) > MAX_ID:
        errors.append(f"id: must match ^[a-z0-9]+(?:-[a-z0-9]+)*$ and be at most {MAX_ID} characters")
    name = data["name"]
    if not (3 <= len(name) <= 80) or "\n" in name:
        errors.append("name: must be 3-80 characters on one line")
    domain = data["domain"]
    if not re.fullmatch(r"[A-Z][A-Za-z0-9]*", domain):
        errors.append("domain: must be CamelCase letters and digits")
    slug = domain_slug(domain) if re.fullmatch(r"[A-Z][A-Za-z0-9]*", domain) else ""
    if domain_dir is not None and domain != domain_dir:
        errors.append(f"domain: {domain!r} does not match directory {domain_dir!r}")
    if domain_dir is not None and file_stem is not None and slug:
        expected = f"{slug}-{file_stem}"
        if skill_id != expected:
            errors.append(f"id: {skill_id!r} must equal {expected!r} (<domain-slug>-<file-stem>)")

    raw_version = data["version"]
    try:
        version = int(raw_version)
    except ValueError:
        errors.append("version: must be a positive integer")
    else:
        if version < 1 or str(version) != raw_version.strip():
            errors.append("version: must be a positive integer")
    if data["severity"] not in SEVERITIES:
        errors.append(f"severity: must be one of {', '.join(SEVERITIES)}")
    description = data["description"]
    if not (40 <= len(description) <= 320) or "\n" in description:
        errors.append("description: must be 40-320 characters on one line")
    safe_testing = data["safe_testing"]
    if not (20 <= len(safe_testing) <= 400):
        errors.append("safe_testing: must be 20-400 characters")

    _check_list(errors, data, "cwe", min_items=1, max_items=6, item_check=lambda v: bool(CWE_RE.fullmatch(v)), item_desc="CWE-<number>")
    _check_list(errors, data, "owasp", min_items=1, max_items=3, item_check=lambda v: bool(OWASP_RE.fullmatch(v)), item_desc="A01:2021..A10:2021")
    _check_list(errors, data, "tags", min_items=2, max_items=8, item_check=lambda v: bool(TAG_RE.fullmatch(v)) and len(v) <= 40, item_desc="lowercase kebab tags")
    _check_list(errors, data, "triggers", min_items=2, max_items=8, item_check=lambda v: 2 <= len(v) <= 64 and v == v.lower() and "\n" not in v, item_desc="lowercase phrases of 2-64 characters")
    _check_list(errors, data, "references", min_items=1, max_items=6, item_check=lambda v: bool(URL_RE.fullmatch(v)), item_desc="https:// URLs")

    if len(body.strip()) < 400:
        errors.append("body: must be at least 400 characters of structured guidance")
    if not body.lstrip().startswith("# "):
        errors.append("body: must start with a level-1 heading")
    sections = parse_sections(body)
    for section in REQUIRED_SECTIONS:
        content = sections.get(section)
        if content is None:
            errors.append(f"body: missing required section '## {section}'")
        elif len(content.strip()) < 20:
            errors.append(f"body: section '## {section}' is too short")
    return errors


def read_skill_file(path: Path, *, domain_dir: str | None = None) -> tuple[Skill | None, list[str]]:
    label = str(path)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, [f"{label}: cannot read file: {exc}"]
    try:
        data, body = parse_front_matter(text)
    except FrontMatterError as exc:
        return None, [f"{label}: front matter error: {exc}"]
    errors = validate_skill_data(
        data,
        body,
        path=label,
        domain_dir=domain_dir,
        file_stem=path.stem,
    )
    if errors:
        return None, [f"{label}: {error}" for error in errors]
    skill = Skill(
        id=data["id"],
        name=data["name"],
        domain=data["domain"],
        domain_slug=domain_slug(data["domain"]),
        version=int(data["version"]),
        severity=data["severity"],
        description=data["description"],
        cwe=tuple(data["cwe"]),
        owasp=tuple(data["owasp"]),
        tags=tuple(data["tags"]),
        triggers=tuple(data["triggers"]),
        safe_testing=data["safe_testing"],
        references=tuple(data["references"]),
        body=body,
        path=label,
    )
    return skill, []
