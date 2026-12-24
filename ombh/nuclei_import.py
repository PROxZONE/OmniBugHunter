"""Import simple HTTP templates written for the nuclei scanner.

Only plain requests with word, regex and status matchers are taken over. Everything that sends
attack traffic, guesses passwords, floods a server or needs nuclei's own expression language is
left out and counted, so nothing is dropped silently. Reading YAML needs PyYAML: pip install pyyaml
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .intel import data_dir

BLOCKED_TAGS = {"dos", "ddos", "intrusive", "fuzz", "fuzzing", "brute-force", "bruteforce", "default-login", "creds-stuffing", "rce", "sqli", "fileupload", "file-upload", "malware", "kev-exploit", "oast", "oob"}
_UNSUPPORTED = ("raw", "payloads", "fuzzing", "race", "unsafe", "pipeline", "iterate-all", "digest-username")
_METHODS = {"GET", "HEAD", "OPTIONS"}
_PARTS = {"": "body", "body": "body", "header": "header", "all_headers": "header", "all": "all", "response": "all"}
_SEVERITIES = {"critical", "high", "medium", "low", "info"}


class ImportProblem(ValueError):
    """The template cannot be used; the text says why."""


@dataclass
class ImportResult:
    signatures: list[dict[str, Any]] = field(default_factory=list)
    skipped: Counter = field(default_factory=Counter)
    path: str = ""


def _load_yaml(text: str) -> Any:
    try:
        import yaml
    except ImportError as exc:
        raise ImportProblem("reading nuclei templates needs PyYAML: pip install pyyaml") from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ImportProblem("not valid YAML") from exc


def _tags(info: dict[str, Any]) -> list[str]:
    raw = info.get("tags") or []
    items = raw.split(",") if isinstance(raw, str) else raw
    return [str(t).strip().lower() for t in items if str(t).strip()]


def _matcher(raw: dict[str, Any]) -> dict[str, Any]:
    kind = raw.get("type")
    if raw.get("internal") or raw.get("encoding"):
        raise ImportProblem("matcher option not supported")
    out: dict[str, Any] = {"type": kind}
    if kind == "status":
        out["values"] = [int(s) for s in raw.get("status") or []]
    elif kind in ("word", "regex"):
        part = _PARTS.get(str(raw.get("part", "")))
        if part is None:
            raise ImportProblem("matcher part not supported")
        out["part"] = part
        out["values"] = [str(v) for v in raw.get("words" if kind == "word" else "regex") or []]
        if any("{{" in v for v in out["values"]):
            raise ImportProblem("matcher uses variables")
        if kind == "regex":
            for value in out["values"]:
                try:
                    re.compile(value)
                except re.error as exc:
                    raise ImportProblem("regular expression not supported by Python") from exc
    else:
        raise ImportProblem(f"matcher type {kind} not supported")
    if not out["values"]:
        raise ImportProblem("empty matcher")
    if raw.get("condition") == "and":
        out["condition"] = "and"
    if raw.get("negative"):
        out["negative"] = True
    if raw.get("case-insensitive"):
        out["ci"] = True
    return out


def _path(raw: str) -> str:
    match = re.fullmatch(r"\{\{(?:BaseURL|RootURL)\}\}(/.*)?", raw.strip())
    if not match or "{{" in (match.group(1) or ""):
        raise ImportProblem("path uses variables")
    return match.group(1) or "/"


def convert(template: dict[str, Any]) -> list[dict[str, Any]]:
    """Turn one parsed template into signature rows, or raise ImportProblem."""
    if not isinstance(template, dict) or not template.get("id") or not isinstance(template.get("info"), dict):
        raise ImportProblem("not a nuclei template")
    if template.get("flow") or template.get("code") or template.get("javascript"):
        raise ImportProblem("uses scripts")
    info = template["info"]
    tags = _tags(info)
    blocked = sorted(BLOCKED_TAGS.intersection(tags))
    if blocked:
        raise ImportProblem("left out for safety: " + ", ".join(blocked))
    requests = template.get("http") or template.get("requests")
    if not isinstance(requests, list) or not requests:
        raise ImportProblem("not an HTTP template")
    if len(requests) > 1:
        raise ImportProblem("needs several linked requests")
    request = requests[0]
    used = [k for k in _UNSUPPORTED if request.get(k)]
    if used:
        raise ImportProblem("uses " + ", ".join(used))
    method = str(request.get("method", "GET")).upper()
    if method not in _METHODS or request.get("body"):
        raise ImportProblem(f"sends {method} data" if method not in _METHODS else "sends a body")
    headers = {str(k): str(v) for k, v in (request.get("headers") or {}).items()}
    if any("{{" in v for v in headers.values()):
        raise ImportProblem("header uses variables")
    matchers = [_matcher(m) for m in request.get("matchers") or []]
    if not any(m["type"] in ("word", "regex") and not m.get("negative") for m in matchers):
        raise ImportProblem("no text to recognise")
    severity = str(info.get("severity", "info")).lower()
    classification = info.get("classification") or {}
    cves = classification.get("cve-id") or []
    cves = [cves] if isinstance(cves, str) else cves
    cwe = classification.get("cwe-id") or ""
    cwe = str(cwe[0] if isinstance(cwe, list) and cwe else cwe or "").split(",")[0].strip().upper()
    is_cve = bool(cves) or any(re.fullmatch(r"cve-\d{4}-\d+", t) for t in tags)
    row: dict[str, Any] = {
        "id": f"nuclei:{template['id']}",
        "title": str(info.get("name") or template["id"]),
        "severity": severity if severity in _SEVERITIES else "info",
        "class": "component.known_vulnerability" if is_cve else "exposure.sensitive_file" if "exposure" in tags else "exposure.admin_console" if "panel" in tags else "misconfig.default_page" if "misconfig" in tags else "technology.detected",
        "paths": [_path(p) for p in request.get("path") or []],
        "method": method,
        "matchers": matchers,
        "condition": "and" if request.get("matchers-condition") == "and" else "or",
        "tags": sorted({*(str(c).lower() for c in cves), *tags})[:12],
        "risk": "active",
    }
    if not row["paths"]:
        raise ImportProblem("no path")
    if headers:
        row["req_headers"] = headers
    if cwe.startswith("CWE-"):
        row["cwe"] = cwe
    for source, target in (("description", "description"), ("impact", "impact"), ("remediation", "fix")):
        if info.get(source):
            row[target] = " ".join(str(info[source]).split())[:600]
    return [row]


def import_folder(source: str | Path, name: str = "", folder: Path | None = None) -> ImportResult:
    """Read every template below ``source`` and write one pack into the user's template folder."""
    root = Path(source).expanduser()
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.suffix in (".yaml", ".yml"))
    if not files:
        raise ImportProblem(f"no .yaml files found in {root}")
    result = ImportResult()
    seen: set[str] = set()
    for file in files:
        try:
            rows = convert(_load_yaml(file.read_text(encoding="utf-8", errors="replace")))
        except ImportProblem as exc:
            if "PyYAML" in str(exc):
                raise
            result.skipped[str(exc)] += 1
            continue
        except (TypeError, ValueError, AttributeError):
            result.skipped["unexpected layout"] += 1
            continue
        for row in rows:
            if row["id"] not in seen:
                seen.add(row["id"])
                result.signatures.append(row)
    if result.signatures:
        pack = re.sub(r"[^A-Za-z0-9_-]+", "-", name or root.stem).strip("-") or "templates"
        target = (folder or data_dir() / "templates") / f"{pack}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps({"pack": pack, "source": str(root), "signatures": result.signatures}, ensure_ascii=False, indent=1), encoding="utf-8")
        result.path = str(target)
    return result
