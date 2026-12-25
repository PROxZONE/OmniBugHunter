"""Findings store: JSON file persistence, dedupe and root-cause clustering."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

from . import branding
from .models import SEVERITY_ORDER, Finding

_ID_SEGMENT_RE = re.compile(
    r"^(?:\d+|0x[0-9a-fA-F]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$"
)


def normalize_url(url: str) -> str:
    """Normalise an endpoint for root-cause grouping.

    Scheme and host are lowercased, the query string is dropped and id-like path
    segments (numeric, UUID, long hex) collapse to ``{id}`` so ``/orders/1001`` and
    ``/orders/1002`` share one endpoint.
    """
    try:
        parsed = urlparse(url)
    except ValueError:
        return url.split("?", 1)[0].rstrip("/") or "/"
    host = (parsed.hostname or "").lower()
    if parsed.port:
        host = f"{host}:{parsed.port}"
    path = parsed.path or "/"
    segments = ["{id}" if _ID_SEGMENT_RE.match(seg) else seg for seg in path.split("/")]
    norm_path = "/".join(segments)
    if len(norm_path) > 1 and norm_path.endswith("/"):
        norm_path = norm_path[:-1]
    return f"{parsed.scheme.lower()}://{host}{norm_path}"


def root_cause_key(finding: Finding) -> str:
    """Same bug class + method + normalised endpoint path + parameter = one root cause."""
    method = (finding.method or "GET").upper()
    if finding.local:  # two lines of one file are two mistakes
        return f"{finding.bug_class}|{method}|{finding.url}|{finding.parameter.lower()}"
    return f"{finding.bug_class}|{method}|{normalize_url(finding.url)}|{(finding.parameter or '').lower()}"


@dataclass
class FindingCluster:
    root_cause: str
    primary: Finding
    findings: list[Finding] = field(default_factory=list)

    @property
    def size(self) -> int:
        return len(self.findings)

    @property
    def duplicates(self) -> list[Finding]:
        return [f for f in self.findings if f.id != self.primary.id]

    @property
    def duplicate_count(self) -> int:
        return self.size - 1

    def to_dict(self) -> dict:
        return {
            "root_cause": self.root_cause,
            "primary_id": self.primary.id,
            "bug_class": self.primary.bug_class,
            "severity": self.primary.severity,
            "method": self.primary.method.upper(),
            "endpoint": normalize_url(self.primary.url),
            "parameter": self.primary.parameter,
            "finding_ids": [f.id for f in self.findings],
            "duplicate_ids": [f.id for f in self.duplicates],
            "size": self.size,
            "duplicate_count": self.duplicate_count,
        }


def cluster_findings(findings: Iterable[Finding]) -> list[FindingCluster]:
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(root_cause_key(f), []).append(f)
    clusters: list[FindingCluster] = []
    for key, items in groups.items():
        ordered = sorted(items, key=lambda f: (-_rank(f.severity), 0 if f.confidence == "confirmed" else 1, f.id))
        clusters.append(FindingCluster(root_cause=key, primary=ordered[0], findings=ordered))
    clusters.sort(key=lambda c: (-_rank(c.primary.severity), -c.size, c.root_cause))
    return clusters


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

    def remove(self, ids: Iterable[str]) -> None:
        for finding_id in list(ids):
            self._findings.pop(finding_id, None)

    def all(self) -> list[Finding]:
        return sorted(self._findings.values(), key=lambda f: (-_rank(f.severity), f.bug_class, f.url))

    def clusters(self) -> list[FindingCluster]:
        return cluster_findings(self.all())

    def duplicate_clusters(self) -> list[FindingCluster]:
        return [c for c in self.clusters() if c.duplicate_count > 0]

    def cluster_stats(self) -> dict[str, int]:
        findings = self.all()
        clusters = cluster_findings(findings)
        return {
            "findings": len(findings),
            "root_causes": len(clusters),
            "duplicates": len(findings) - len(clusters),
            "duplicate_clusters": sum(1 for c in clusters if c.duplicate_count > 0),
            "largest_cluster": max((c.size for c in clusters), default=0),
        }

    def __len__(self) -> int:
        return len(self._findings)

    def save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        findings = self.all()
        clusters = cluster_findings(findings)
        payload = {
            "version": 1,
            **branding.JSON,
            "count": len(self._findings),
            "summary": self.cluster_stats(),
            "clusters": [c.to_dict() for c in clusters],
            "findings": [{**f.to_dict(), "root_cause": root_cause_key(f)} for f in findings],
        }
        self.path.write_text(json.dumps(payload, indent=2, ensure_ascii=False))

    def load(self) -> None:
        data = json.loads(self.path.read_text())
        items = data.get("findings", []) if isinstance(data, dict) else data
        for item in items:
            f = Finding.from_dict(item)
            self._findings[f.id] = f


def _rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 0
