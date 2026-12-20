"""Atomic writes, timestamped backups with rollback, and duplicate clustering."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .schema import Skill
from .textutil import token_set

BACKUP_DIR_NAME = ".ombh-backups"
DEFAULT_KEEP_BACKUPS = 10


def content_hash(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def atomic_write_text(path: str | Path, text: str, *, encoding: str = "utf-8", mode: int | None = None) -> Path:
    return atomic_write_bytes(path, text.encode(encoding), mode=mode)


def atomic_write_bytes(path: str | Path, data: bytes, *, mode: int | None = None) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return target


def _safe_rel(relpath: str) -> str:
    rel = Path(relpath)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise ValueError(f"unsafe relative path: {relpath!r}")
    return rel.as_posix()


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


class BackupStore:
    """Timestamped file backups under ``<root>/.ombh-backups/<timestamp>/``."""

    def __init__(self, root: str | Path, keep: int = DEFAULT_KEEP_BACKUPS) -> None:
        self.root = Path(root)
        self.base = self.root / BACKUP_DIR_NAME
        self.keep = keep

    def _new_id(self) -> str:
        base_id = _timestamp()
        candidate = base_id
        counter = 1
        while (self.base / candidate).exists():
            candidate = f"{base_id}-{counter}"
            counter += 1
        return candidate

    def create_backup(self, relpaths: Iterable[str]) -> str | None:
        existing = [(_safe_rel(r), self.root / _safe_rel(r)) for r in relpaths]
        existing = [(rel, path) for rel, path in existing if path.is_file()]
        if not existing:
            return None
        backup_id = self._new_id()
        backup_dir = self.base / backup_id
        files_meta: dict[str, str] = {}
        for rel, src in existing:
            dest = backup_dir / "files" / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            data = src.read_bytes()
            atomic_write_bytes(dest, data)
            files_meta[rel] = content_hash(data)
        manifest = {
            "backup_id": backup_id,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "root": str(self.root.resolve()),
            "files": files_meta,
        }
        atomic_write_text(
            backup_dir / "manifest.json",
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        )
        self.prune()
        return backup_id

    def list_backups(self) -> list[dict[str, object]]:
        if not self.base.is_dir():
            return []
        items: list[dict[str, object]] = []
        for entry in sorted(self.base.iterdir(), reverse=True):
            manifest_path = entry / "manifest.json"
            if not entry.is_dir() or not manifest_path.is_file():
                continue
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            items.append(
                {
                    "backup_id": entry.name,
                    "created_at": manifest.get("created_at", ""),
                    "files": sorted(manifest.get("files", {}).keys()),
                }
            )
        return items

    def latest_id(self) -> str | None:
        backups = self.list_backups()
        return str(backups[0]["backup_id"]) if backups else None

    def restore(self, backup_id: str | None = None) -> list[str]:
        chosen = backup_id or self.latest_id()
        if not chosen:
            raise FileNotFoundError("no backups available")
        if "/" in chosen or "\\" in chosen or chosen in (".", ".."):
            raise ValueError(f"invalid backup id: {chosen!r}")
        backup_dir = self.base / chosen
        manifest_path = backup_dir / "manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"backup not found: {chosen}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        restored: list[str] = []
        for rel, expected_hash in sorted(manifest.get("files", {}).items()):
            rel_safe = _safe_rel(rel)
            src = backup_dir / "files" / rel_safe
            if not src.is_file():
                raise FileNotFoundError(f"backup file missing: {rel_safe}")
            data = src.read_bytes()
            if content_hash(data) != expected_hash:
                raise ValueError(f"backup file hash mismatch: {rel_safe}")
            atomic_write_bytes(self.root / rel_safe, data)
            restored.append(rel_safe)
        return restored

    def prune(self) -> list[str]:
        if self.keep <= 0 or not self.base.is_dir():
            return []
        backups = [str(item["backup_id"]) for item in self.list_backups()]
        removed: list[str] = []
        for backup_id in backups[self.keep :]:
            shutil.rmtree(self.base / backup_id, ignore_errors=True)
            removed.append(backup_id)
        return removed


def write_plan(
    root: str | Path,
    files: dict[str, str],
    *,
    backup: bool = True,
    dry_run: bool = False,
) -> dict[str, object]:
    """Write ``files`` (relative posix path -> text) atomically with optional backups."""
    base = Path(root)
    normalized: dict[str, str] = {}
    for relpath, text in files.items():
        rel = _safe_rel(relpath)
        if rel in normalized:
            raise ValueError(f"duplicate output path: {rel}")
        normalized[rel] = text
    changed: list[str] = []
    updates: list[str] = []
    unchanged: list[str] = []
    for rel in sorted(normalized):
        target = base / rel
        if target.is_file():
            try:
                current = target.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                current = None
            if current == normalized[rel]:
                unchanged.append(rel)
                continue
            updates.append(rel)
        changed.append(rel)
    result: dict[str, object] = {
        "root": str(base),
        "dry_run": dry_run,
        "written": [],
        "would_write": changed,
        "unchanged": unchanged,
        "backup_id": None,
    }
    if dry_run:
        return result
    base.mkdir(parents=True, exist_ok=True)
    backup_id = BackupStore(base).create_backup(updates) if backup and updates else None
    written: list[str] = []
    for rel in changed:
        atomic_write_text(base / rel, normalized[rel])
        written.append(rel)
    result["written"] = written
    result["backup_id"] = backup_id
    return result


def _exact_signature(skill: Skill) -> str:
    body = " ".join(skill.body.lower().split())
    return content_hash(skill.description.strip().lower() + "\n" + body)


def cluster_duplicates(skills: Iterable[Skill], *, threshold: float = 0.82) -> list[dict[str, object]]:
    """Cluster near-duplicate or identical skills using token Jaccard similarity."""
    items = sorted(skills, key=lambda s: s.id)
    n = len(items)
    if n < 2:
        return []
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    signatures = [
        token_set(" ".join([s.name, s.description, " ".join(s.tags), " ".join(s.triggers)])) for s in items
    ]
    exact = [_exact_signature(s) for s in items]
    best_pair: dict[tuple[int, int], float] = {}
    identical: set[int] = set()
    for i in range(n):
        for j in range(i + 1, n):
            if exact[i] == exact[j]:
                identical.add(i)
                identical.add(j)
                union(i, j)
                best_pair[(i, j)] = 1.0
                continue
            a, b = signatures[i], signatures[j]
            if not a or not b:
                continue
            sim = len(a & b) / len(a | b)
            if sim >= threshold:
                union(i, j)
                best_pair[(i, j)] = max(best_pair.get((i, j), 0.0), sim)
    groups: dict[int, list[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    clusters: list[dict[str, object]] = []
    for members in groups.values():
        if len(members) < 2:
            continue
        ids = sorted(items[i].id for i in members)
        sims = [sim for (i, j), sim in best_pair.items() if i in members and j in members]
        clusters.append(
            {
                "skills": ids,
                "size": len(ids),
                "max_similarity": round(max(sims), 3) if sims else 0.0,
                "reason": "identical-content" if all(i in identical for i in members) or len({exact[i] for i in members}) == 1 else "near-duplicate",
            }
        )
    clusters.sort(key=lambda c: str(c["skills"][0]))
    return clusters
