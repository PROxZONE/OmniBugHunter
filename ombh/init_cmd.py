"""Engagement scaffolding for ``ombh init``.

Creates an engagement directory with a scope template (unauthorized by default), an
audit metadata file with an append-only event list, and folders for traces, findings
and reports. Existing files are never overwritten unless ``force`` is set.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

ENGAGEMENT_DIRS = ("traces", "findings", "reports")


class InitRefused(RuntimeError):
    def __init__(self, existing: list[str]):
        self.existing = existing
        super().__init__(f"refusing to overwrite existing files without --force: {', '.join(existing)}")


@dataclass
class InitResult:
    root: Path
    files: list[str] = field(default_factory=list)
    dirs: list[str] = field(default_factory=list)
    overwritten: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def scope_template(engagement: str) -> dict:
    return {
        "engagement": engagement,
        "targets": [],
        "authorized": False,
        "authorization_note": "",
        "exclude": [],
        "max_rps": 5.0,
        "max_requests": 1500,
        "timeout": 10.0,
        "allow_local": False,
        "identities": {},
    }


def audit_template(engagement: str, now: str | None = None) -> dict:
    stamp = now or _now()
    return {
        "tool": "omnibughunter",
        "tool_version": __version__,
        "engagement": engagement,
        "created_at": stamp,
        "updated_at": stamp,
        "scope_file": "scope.json",
        "findings_file": "findings/findings.json",
        "status": "initialized",
        "disclaimer": "Only test systems you own or are explicitly authorized in writing to test.",
        "events": [
            {"at": stamp, "event": "init", "tool_version": __version__, "detail": "engagement scaffolded; authorization pending"},
        ],
    }


def record_audit_event(root: str | Path, event: str, detail: str = "") -> dict:
    """Append an event to ``<root>/audit.json`` and return the updated record."""
    path = Path(root) / "audit.json"
    data = json.loads(path.read_text()) if path.exists() else audit_template(Path(root).resolve().name)
    stamp = _now()
    data.setdefault("events", []).append({"at": stamp, "event": event, "tool_version": __version__, "detail": detail})
    data["updated_at"] = stamp
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    return data


def scaffold_files(engagement: str, now: str | None = None) -> dict[str, str]:
    return {
        "scope.json": json.dumps(scope_template(engagement), indent=2, ensure_ascii=False) + "\n",
        "audit.json": json.dumps(audit_template(engagement, now), indent=2, ensure_ascii=False) + "\n",
        **{f"{d}/.gitkeep": "" for d in ENGAGEMENT_DIRS},
    }


def init_engagement(directory: str | Path, engagement: str | None = None, force: bool = False) -> InitResult:
    root = Path(directory)
    name = engagement or root.resolve().name or "engagement"
    payload = scaffold_files(name)
    existing = [rel for rel in payload if (root / rel).exists()]
    if existing and not force:
        raise InitRefused(existing)
    for d in ENGAGEMENT_DIRS:
        (root / d).mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    overwritten: list[str] = []
    for rel, content in payload.items():
        target = root / rel
        if rel in existing:
            overwritten.append(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        written.append(str(target))
    scope_path = root / "scope.json"
    steps = [
        f"edit {scope_path}: set targets, authorized=true and authorization_note (or keep authorized=false to stay read-only)",
        f"ombh scope-check --scope {scope_path} --url https://your-target.example",
        f"ombh scan --scope {scope_path} --active --out {root / 'findings' / 'findings.json'} --report {root / 'reports' / 'report.md'}",
    ]
    return InitResult(root=root.resolve(), files=written, dirs=[str(root / d) for d in ENGAGEMENT_DIRS], overwritten=overwritten, next_steps=steps)
