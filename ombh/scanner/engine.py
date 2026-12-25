"""Scan engine: discovery + check orchestration, dedupe, stats and trace logging."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .. import intel
from ..http import HttpClient, Response
from ..models import Finding
from ..scope import BudgetExceeded, ScopeGuard, ScopePolicy, ScopeViolation
from ..store import FindingsStore
from . import (  # noqa: F401  (importing a module registers its checks)
    access, advanced, ai_apps, api, auth, authz, browser, business, client_side, domain, edge, exposure, frameworks, graphql, headers, identity, infra,
    injection, jwt, languages, named, perimeter, redirect, signatures, smuggling, stored_sql, tls_attacks, web,
)
from .base import DEPTHS, ScanContext, all_check_names, check_catalog, get_checks
from .discovery import discover
from .oob import close_listener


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
    targets: list[str] = field(default_factory=list)
    depth: str = "normal"
    intrusive: bool = False
    # Checks that were left out, with the reason, so a clean report never hides a test that did not run.
    checks_skipped: dict[str, str] = field(default_factory=dict)
    limits: dict[str, Any] = field(default_factory=dict)
    technologies: dict[str, str] = field(default_factory=dict)
    started_at: str = ""
    finished: bool = True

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
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("the recipe must be a JSON object")
    return data


def _recipe_for(recipe: dict[str, Any], target: str, first: bool) -> dict[str, Any]:
    """The recipe belongs to the first target; others can have their own under ``targets``."""
    own = (recipe.get("targets") or {}).get(target)
    return own if own is not None else recipe if first else {}


def run_scan(
    policy: ScopePolicy,
    *,
    recipe: dict[str, Any] | None = None,
    active: bool = False,
    check_names: list[str] | None = None,
    out_path: str | Path | None = None,
    trace_dir: str | Path | None = None,
    log: Callable[[str], None] = lambda m: None,
    depth: str = "normal",
    intrusive: bool = False,
    skip_checks: list[str] | None = None,
    append: bool = False,
) -> ScanResult:
    """Run the checks. ``out_path`` gets the findings of this scan only, or with ``append`` also the ones it already has."""
    started = time.monotonic()
    recipe = recipe or {}
    if depth not in DEPTHS:
        raise ValueError(f"unknown depth {depth!r}; use one of {', '.join(DEPTHS)}")
    for name in [*(check_names or []), *(skip_checks or [])]:
        if name not in all_check_names():
            raise ValueError(f"unknown checks: {[name]}. Available: {all_check_names()}")
    guard = ScopeGuard(policy, active=active)
    if active and not guard.allows("active"):
        raise ScopeViolation("the permission named in the scope file covers reading only; run without --active")
    if intrusive and not guard.allows("intrusive"):
        raise ScopeViolation("intrusive checks are not covered by the permission named in the scope file")
    client = HttpClient(guard, retries=1)
    targets = [t for t in policy.targets if "://*." not in t]
    if not targets:
        raise ScopeViolation("the scope file only has wildcard targets; add at least one full address to start from")
    stats = ScanStats(
        engagement=policy.engagement, target=targets[0], active=active, targets=targets, depth=depth, intrusive=intrusive,
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        limits={
            "max_rps": guard.limits.max_rps, "max_requests": guard.limits.max_requests, "workers": guard.limits.workers,
            "government": guard.limits.government, "program": guard.limits.program_type, "notes": list(guard.limits.notes),
        },
    )
    for note in [*policy.warnings, *guard.limits.notes]:
        log(f"note: {note}")
    # Findings of an earlier scan must not look like open problems of this one.
    store = FindingsStore(out_path if append else None)
    store.path = Path(out_path) if out_path else None
    trace_file = None
    if trace_dir:
        tdir = Path(trace_dir)
        tdir.mkdir(parents=True, exist_ok=True)
        trace_file = tdir / f"scan-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.jsonl"

    def trace(event: dict[str, Any]) -> None:
        if trace_file:
            with trace_file.open("a") as fh:
                fh.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), **event}, ensure_ascii=False, default=str) + "\n")

    checks = []
    for check in get_checks(check_names, active=active, intrusive=intrusive):
        if check.name in (skip_checks or []):
            stats.checks_skipped[check.name] = "skipped on request"
        elif not active or all(guard.allows(need) for need in check.needs):
            checks.append(check)
        else:
            stats.checks_skipped[check.name] = "needs permission for: " + ", ".join(n for n in check.needs if not guard.allows(n))

    if check_names is None:
        for row in check_catalog():
            if (row["risk"] == "intrusive" and not (active and intrusive)) or (row["risk"] == "active" and not active):
                stats.checks_skipped.setdefault(row["name"], "needs --active" if row["risk"] == "active" else "needs --active --intrusive")

    contexts: list[ScanContext] = []
    try:
        for index, base_url in enumerate(targets):
            ctx = ScanContext(
                base_url=base_url, client=client, guard=guard, recipe=_recipe_for(recipe, base_url, index == 0),
                active=active, log=log, intrusive=intrusive, depth=depth,
            )
            contexts.append(ctx)
            remember = _cookie_recorder(ctx)
            client.observers.append(remember)
            try:
                _scan_target(ctx, checks, stats, store, trace)
            finally:
                client.observers.remove(remember)
                close_listener(ctx)
        drop_twins(store)
    except BudgetExceeded as exc:
        stats.finished = False
        stats.errors.append(str(exc))
        log(f"stopped: {exc}")
        done = set(stats.checks_run)
        for check in checks:
            if check.name not in done:
                stats.checks_skipped[check.name] = f"not reached: {exc}"
    finally:
        stats.requests_made = guard.requests_made
        stats.elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        stats.findings_count = len(store)
        store.save()
        trace({"event": "scan_complete", "stats": stats.to_dict()})

    first = contexts[0]
    return ScanResult(stats=stats, findings=store.all(), discovery=first.discovery, store=store, ctx=first)


def _cookie_recorder(ctx: ScanContext) -> Callable[[Response], None]:
    """Keep the first answer for every cookie the site sets, whichever check caused it."""
    seen: dict[str, Response] = ctx.extra.setdefault("cookie_responses", {})

    def remember(resp: Response) -> None:
        for raw in resp.set_cookies:
            path = next((p.strip().lower() for p in raw.split(";")[1:] if p.strip().lower().startswith("path=")), "")
            key = raw.split("=", 1)[0].strip() + ";" + path
            if len(seen) < 2000:
                seen.setdefault(key, resp)

    return remember


def mark_exploited(findings: list[Finding]) -> None:
    """Point out CVEs that CISA lists as used in real attacks: these come first."""
    for finding in findings:
        known = [e for e in (intel.exploited(t) for t in finding.tags if t.startswith("cve-")) if e]
        if known and "known-exploited" not in finding.tags:
            finding.tags.append("known-exploited")
            finding.description += " CISA lists it as used in real attacks: " + ", ".join(f"{k['cve']} (since {k['added']}{', also by ransomware groups' if k['ransomware'] else ''})" for k in known) + "."


def drop_twins(store: FindingsStore) -> None:
    """A signature that repeats what a dedicated check already reported for the same address adds nothing."""
    dedicated = {(f.method, f.url) for f in store.all() if f.check not in ("signatures", "templates") and f.bug_class.startswith("exposure.")}
    store.remove(f.id for f in store.all() if f.check in ("signatures", "templates") and f.bug_class.startswith("exposure.") and (f.method, f.url) in dedicated)


def _scan_target(ctx: ScanContext, checks: list[Any], stats: ScanStats, store: FindingsStore, trace: Callable[[dict[str, Any]], None]) -> None:
    ctx.log(f"discovering {ctx.base_url} ...")
    ctx.discovery = discover(ctx)
    stats.pages_crawled += len(ctx.discovery.pages)
    stats.endpoints_found += len(ctx.discovery.endpoints)
    trace({"event": "discovery", "target": ctx.base_url, "pages": ctx.discovery.pages, "endpoints": [e.__dict__ for e in ctx.discovery.endpoints]})
    ctx.log(f"found {len(ctx.discovery.pages)} pages and {len(ctx.discovery.endpoints)} endpoints")
    for check in checks:
        t0 = time.monotonic()
        if check.name not in stats.checks_run:
            stats.checks_run.append(check.name)
        try:
            found = check.run(ctx) or []
        except BudgetExceeded as exc:
            ctx.halted = exc
            found = []
        except Exception as exc:  # isolate a failing check, keep the scan running
            stats.errors.append(f"{check.name}: {exc!r}")
            trace({"event": "check_error", "check": check.name, "error": repr(exc)})
            ctx.log(f"[{check.name}] error: {exc!r}")
            continue
        mark_exploited(found)
        for finding in found:
            finding.check = finding.check or check.name
        added = store.extend(found)
        spent = (time.monotonic() - t0) * 1000
        entry = stats.per_check.setdefault(check.name, {"findings": 0, "new": 0, "elapsed_ms": 0.0})
        entry["findings"] += len(found)
        entry["new"] += added
        entry["elapsed_ms"] = round(entry["elapsed_ms"] + spent, 1)
        trace({"event": "check", "check": check.name, "findings": [f.to_dict() for f in found], "elapsed_ms": round(spent, 1)})
        ctx.log(f"[{check.name}] {len(found)} finding(s) in {spent:.0f}ms")
        if ctx.halted:
            raise ctx.halted
    stats.technologies.update(ctx.discovery.technologies)
