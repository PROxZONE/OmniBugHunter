"""Scan history: every scan is kept in one local SQLite file, so results can be compared over time.

The file is ``~/.ombh/history.sqlite3`` (or ``$OMBH_DATA/history.sqlite3``). It can hold sensitive
findings, so it is created readable by the current user only.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .intel import data_dir
from .models import SEVERITY_ORDER, Finding
from .store import root_cause_key

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement TEXT NOT NULL,
    target TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    active INTEGER NOT NULL,
    depth TEXT NOT NULL,
    requests INTEGER NOT NULL,
    complete INTEGER NOT NULL,
    stats TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    cause TEXT NOT NULL,
    severity TEXT NOT NULL,
    bug_class TEXT NOT NULL,
    url TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_by_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS findings_by_class ON findings(bug_class);
"""


def default_path() -> Path:
    return data_dir() / "history.sqlite3"


class History:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else default_path()

    def _open(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript(_SCHEMA)
        return db

    def add(self, stats: dict[str, Any], findings: Iterable[Finding]) -> int:
        """Store one finished scan and return its number."""
        rows = [(root_cause_key(f), f.severity, f.bug_class, f.url, json.dumps(f.to_dict(), ensure_ascii=False)) for f in findings]
        when = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with closing(self._open()) as db, db:
            scan = db.execute(
                "INSERT INTO scans (engagement, target, finished_at, active, depth, requests, complete, stats) VALUES (?,?,?,?,?,?,?,?)",
                (
                    stats.get("engagement", ""), stats.get("target", ""), when, int(bool(stats.get("active"))), stats.get("depth", "normal"),
                    int(stats.get("requests_made", 0)), int(bool(stats.get("finished", True))), json.dumps(stats, ensure_ascii=False, default=str),
                ),
            ).lastrowid
            db.executemany("INSERT INTO findings VALUES (?,?,?,?,?,?)", [(scan, *row) for row in rows])
        return int(scan or 0)

    def scans(self, engagement: str = "", limit: int = 50) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        where, args = ("WHERE engagement = ?", [engagement]) if engagement else ("", [])
        with closing(self._open()) as db:
            out = []
            for row in db.execute(f"SELECT * FROM scans {where} ORDER BY id DESC LIMIT ?", [*args, limit]):
                counts = dict.fromkeys(reversed(SEVERITY_ORDER), 0)
                counts.update({r["severity"]: r["n"] for r in db.execute("SELECT severity, COUNT(*) AS n FROM findings WHERE scan_id = ? GROUP BY severity", (row["id"],))})
                item = {k: row[k] for k in ("id", "engagement", "target", "finished_at", "depth", "requests")}
                out.append({**item, "active": bool(row["active"]), "complete": bool(row["complete"]), "severity": counts, "total": sum(counts.values())})
        return out

    def stats(self, scan: int) -> dict[str, Any]:
        with closing(self._open()) as db:
            row = db.execute("SELECT stats FROM scans WHERE id = ?", (scan,)).fetchone()
        if row is None:
            raise KeyError(f"no scan number {scan} in {self.path}")
        return json.loads(row["stats"])

    def findings(self, scan: int) -> list[Finding]:
        self.stats(scan)
        with closing(self._open()) as db:
            return [Finding.from_dict(json.loads(r["data"])) for r in db.execute("SELECT data FROM findings WHERE scan_id = ?", (scan,))]

    def last_two(self, engagement: str = "") -> tuple[int, int]:
        """The two newest scans of the same engagement."""
        rows = self.scans(engagement, limit=1000)
        if rows:
            rows = [r for r in rows if r["engagement"] == rows[0]["engagement"]]
        if len(rows) < 2:
            raise KeyError("need two saved scans of the same engagement to compare")
        return rows[1]["id"], rows[0]["id"]

    def remove(self, scan: int) -> None:
        self.stats(scan)
        with closing(self._open()) as db, db:
            db.execute("DELETE FROM scans WHERE id = ?", (scan,))


def compare(before: Iterable[Finding], after: Iterable[Finding], after_stats: dict[str, Any] | None = None) -> dict[str, list[Finding]]:
    """Sort findings into new, still open, gone and not re-tested.

    A finding is only called gone when the check that found it ran again in the newer scan.
    """
    old = {root_cause_key(f): f for f in before}
    new = {root_cause_key(f): f for f in after}
    stats = after_stats or {}
    ran = set(stats.get("checks_run") or [])
    complete = stats.get("finished", True)
    missing = [f for key, f in old.items() if key not in new]

    def tested(finding: Finding) -> bool:
        return complete and (not ran or not finding.check or finding.check in ran)

    rank = lambda f: (-SEVERITY_ORDER.index(f.severity), f.bug_class, f.url)  # noqa: E731
    return {
        "new": sorted((f for key, f in new.items() if key not in old), key=rank),
        "open": sorted((f for key, f in new.items() if key in old), key=rank),
        "gone": sorted((f for f in missing if tested(f)), key=rank),
        "not_retested": sorted((f for f in missing if not tested(f)), key=rank),
    }
