"""Findings store: JSON file persistence with dedupe and merge."""

from __future__ import annotations

import json
from pathlib import Path

from .models import Finding


class FindingsStore:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._findings: dict[str, Finding] = {}
        if self.path and self.path.exists():
            self.load()

    def add(self, finding: Finding) -> bool:
        """Add a finding; returns False if an equivalent one already exists."""
        if finding.id in self._findings:
            existing = self._findings[finding.id]
            if existing.confidence != "confirmed" and finding.confidence == "confirmed":
                self._findings[finding.id] = finding
                return True
            return False
        self._findings[finding.id] = finding
        return True

    def extend(self, findings: list[Finding]) -> int:
        added = 0
        for f in findings:
            if self.add(f):
                added += 1
        return added

    def all(self) -> list[Finding]:
        return sorted(
            self._findings.values(),
            key=lambda f: (-f.severity_rank(), f.bug_class, f.url)
            if hasattr(f, "severity_rank")
            else (-_rank(f.severity), f.bug_class, f.url),
        )

    def __len__(self) -> int:
        return len(self._findings)

    def save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "count": len(self._findings),
            "findings": [f.to_dict() for f in self.all()],
        }
        self.path.write_text(json.dumps(payload, indent=2, ensure_ascii=False))

    def load(self) -> None:
        data = json.loads(self.path.read_text())
        items = data.get("findings", []) if isinstance(data, dict) else data
        for item in items:
            f = Finding.from_dict(item)
            self._findings[f.id] = f


def _rank(severity: str) -> int:
    order = ["info", "low", "medium", "high", "critical"]
    return order.index(severity) if severity in order else 0
