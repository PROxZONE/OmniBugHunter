"""Findings store: JSON file persistence with dedupe, merge, atomic writes, and backups."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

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

    def cluster_duplicates(self) -> dict[str, list[Finding]]:
        """Group findings by root-cause tuple (cwe/bug_class, method, path)."""
        clusters: dict[str, list[Finding]] = defaultdict(list)
        for f in self.all():
            parsed = urlsplit(f.url or "")
            key_cls = f.cwe or f.bug_class
            key = f"{key_cls}|{f.method.upper()}|{parsed.path or '/'}"
            clusters[key].append(f)
        return dict(clusters)

    def backup(self, backup_dir: str | Path | None = None, max_backups: int = 20) -> Path | None:
        """Create a timestamped backup copy of the current persisted store file."""
        if not self.path or not self.path.exists():
            return None
        bdir = Path(backup_dir) if backup_dir else self.path.parent / "backups"
        bdir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        dest = bdir / f"{self.path.stem}-{stamp}{self.path.suffix or '.json'}"
        shutil.copy2(self.path, dest)
        existing = sorted(bdir.glob(f"{self.path.stem}-*{self.path.suffix or '.json'}"))
        while max_backups > 0 and len(existing) > max_backups:
            old = existing.pop(0)
            old.unlink(missing_ok=True)
        return dest

    def save(self, create_backup: bool = False, backup_dir: str | Path | None = None) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if create_backup and self.path.exists():
            self.backup(backup_dir=backup_dir)
        payload = {
            "version": 1,
            "count": len(self._findings),
            "findings": [f.to_dict() for f in self.all()],
        }
        data = json.dumps(payload, indent=2, ensure_ascii=False)
        fd, tmp_name = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def load(self) -> None:
        data = json.loads(self.path.read_text(encoding="utf-8"))
        items = data.get("findings", []) if isinstance(data, dict) else data
        for item in items:
            f = Finding.from_dict(item)
            self._findings[f.id] = f


def _rank(severity: str) -> int:
    order = ["info", "low", "medium", "high", "critical"]
    return order.index(severity) if severity in order else 0
