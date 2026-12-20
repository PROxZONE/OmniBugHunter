"""Scan engine: discovery + check orchestration, dedupe, stats and trace logging."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ..http import HttpClient
from ..models import Finding
from ..scope import BudgetExceeded, ScopeGuard, ScopePolicy
from ..store import FindingsStore
from . import advanced, api, auth, authz, business, frameworks, headers, injection, languages, redirect, web  # noqa: F401  (register checks)
from .base import ScanContext, all_check_names, get_checks
from .discovery import discover


@dataclass
class ScanStats:
    engagement: str
    target: str
    active: bool
    checks_run: list[str] = field(default_factory=list)
    requests_made: int = 0
    pages_crawled: int = 0
    endpoints_found: int = 0
    findings_count: int = 0
    elapsed_ms: float = 0.0
    per_check: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ScanResult:
    stats: ScanStats
    findings: list[Finding]
    discovery: Any
    store: FindingsStore
    ctx: Any = None


def load_recipe(path: str | Path | None) -> dict[str, Any]:
    if not path:
        return {}
    p = Path(path)
    if not p.exists():
        return {}
    return json.loads(p.read_text())


def run_scan(
    policy: ScopePolicy,
    *,
    recipe: dict[str, Any] | None = None,
    active: bool = False,
    check_names: list[str] | None = None,
    out_path: str | Path | None = None,
    trace_dir: str | Path | None = None,
    log: Callable[[str], None] = lambda m: None,
) -> ScanResult:
    started = time.monotonic()
    recipe = recipe or {}
    guard = ScopeGuard(policy, active=active)
    client = HttpClient(guard, retries=1)
    base_url = policy.targets[0]
    ctx = ScanContext(
        base_url=base_url,
        client=client,
        guard=guard,
        recipe=recipe,
        active=active,
        log=log,
    )
    stats = ScanStats(engagement=policy.engagement, target=base_url, active=active)
    store = FindingsStore(out_path)
    trace_file = None
    if trace_dir:
        tdir = Path(trace_dir)
        tdir.mkdir(parents=True, exist_ok=True)
        trace_file = tdir / f"scan-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.jsonl"

    def trace(event: dict[str, Any]) -> None:
        if trace_file:
            with trace_file.open("a") as fh:
                fh.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), **event}, ensure_ascii=False) + "\n")

    try:
        log(f"discovering {base_url} ...")
        ctx.discovery = discover(ctx)
        stats.pages_crawled = len(ctx.discovery.pages)
        stats.endpoints_found = len(ctx.discovery.endpoints)
        trace({"event": "discovery", "pages": ctx.discovery.pages, "endpoints": [e.__dict__ for e in ctx.discovery.endpoints]})

        if check_names is not None:
            unknown = [n for n in check_names if n not in all_check_names()]
            if unknown:
                raise ValueError(f"unknown checks: {unknown}. Available: {all_check_names()}")
        checks = get_checks(check_names, active=active)
        for check in checks:
            if check.risk == "active" and not active:
                continue
            t0 = time.monotonic()
            stats.checks_run.append(check.name)
            try:
                found = check.run(ctx)
            except BudgetExceeded as exc:
                stats.errors.append(str(exc))
                log(f"[{check.name}] stopped: {exc}")
                break
            except Exception as exc:  # isolate a failing check, keep the scan running
                stats.errors.append(f"{check.name}: {exc!r}")
                trace({"event": "check_error", "check": check.name, "error": repr(exc)})
                log(f"[{check.name}] error: {exc!r}")
                continue
            added = store.extend(found or [])
            dt = (time.monotonic() - t0) * 1000
            stats.per_check[check.name] = {"findings": len(found or []), "new": added, "elapsed_ms": round(dt, 1)}
            trace({"event": "check", "check": check.name, "findings": [f.to_dict() for f in found or []], "elapsed_ms": round(dt, 1)})
            log(f"[{check.name}] {len(found or [])} finding(s) in {dt:.0f}ms")
    except BudgetExceeded as exc:
        stats.errors.append(str(exc))
        log(f"stopped: {exc}")
    finally:
        stats.requests_made = guard.requests_made
        stats.elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        stats.findings_count = len(store)
        store.save()
        trace({"event": "scan_complete", "stats": stats.to_dict()})

    return ScanResult(stats=stats, findings=store.all(), discovery=ctx.discovery, store=store, ctx=ctx)
