"""Bounded capacity / load testing for systems you own or are contracted to test.

This measures how a system copes with load and **stops the moment it shows strain**. It is not a
denial-of-service tool and has no flood mode: it raises the number of simultaneous users in stages,
watches the error rate and the response time after every stage, and backs off at once when the
target starts to fail (errors climb, the server returns 429/503, or latency spikes). Backing off
instead of piling on is exactly what separates a capacity measurement from an attack.

Rules that always hold:
  - the authorization gate applies (``authorized: true`` and an authorization note, like every scan);
  - it needs the ``load`` capability, so a public disclosure program (VDP) can never run it;
  - every address is checked against the scope allowlist, the SSRF/metadata block and the test window;
  - a method that changes data (POST/PUT/PATCH/DELETE) additionally needs ``state_change``;
  - concurrency, stage length and total time are capped in code, whatever the scope file asks for.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

from . import branding
from .http import HttpClient
from .scope import ScopeGuard, ScopePolicy, ScopeViolation, TestingStopped

# Hard ceilings. The scope file may ask for less, never for more.
MAX_WORKERS = 200
MAX_SECONDS_PER_STAGE = 120
MAX_TOTAL_SECONDS = 600
MAX_TOTAL_REQUESTS = 2_000_000
DEFAULT_RAMP = (1, 2, 5, 10, 20, 50)
DEFAULT_STAGE_SECONDS = 10.0
DEFAULT_MAX_ERROR_RATE = 0.10
DEFAULT_LATENCY_SPIKE = 8.0
SAFE_METHODS = ("GET", "HEAD")


@dataclass
class LoadPlan:
    url: str
    method: str = "GET"
    ramp: tuple[int, ...] = DEFAULT_RAMP
    stage_seconds: float = DEFAULT_STAGE_SECONDS
    max_error_rate: float = DEFAULT_MAX_ERROR_RATE
    latency_spike: float = DEFAULT_LATENCY_SPIKE
    timeout: float = 10.0
    headers: dict[str, str] = field(default_factory=dict)
    identity: str = ""

    def normalised(self) -> "LoadPlan":
        """A copy with every value clamped to its safe ceiling. Call before running."""
        ramp = tuple(min(max(1, int(n)), MAX_WORKERS) for n in (self.ramp or DEFAULT_RAMP))
        stage_seconds = min(max(0.5, float(self.stage_seconds)), MAX_SECONDS_PER_STAGE)
        # Keep the whole test within the total-time ceiling by dropping the highest stages if needed.
        while len(ramp) * stage_seconds > MAX_TOTAL_SECONDS and len(ramp) > 1:
            ramp = ramp[:-1]
        return LoadPlan(
            url=self.url,
            method=self.method.upper(),
            ramp=ramp,
            stage_seconds=stage_seconds,
            max_error_rate=min(max(0.01, float(self.max_error_rate)), 1.0),
            latency_spike=max(1.5, float(self.latency_spike)),
            timeout=min(max(1.0, float(self.timeout)), 60.0),
            headers=dict(self.headers),
            identity=self.identity,
        )


@dataclass
class StageResult:
    workers: int
    seconds: float
    requests: int
    errors: int
    status_counts: dict[int, int]
    throughput: float  # successful-and-error responses per second
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float

    @property
    def error_rate(self) -> float:
        return self.errors / self.requests if self.requests else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "workers": self.workers,
            "seconds": round(self.seconds, 2),
            "requests": self.requests,
            "errors": self.errors,
            "error_rate": round(self.error_rate, 4),
            "status_counts": {str(k): v for k, v in sorted(self.status_counts.items())},
            "throughput_rps": round(self.throughput, 1),
            "latency_ms": {"p50": round(self.p50_ms, 1), "p95": round(self.p95_ms, 1), "p99": round(self.p99_ms, 1), "max": round(self.max_ms, 1)},
        }


@dataclass
class LoadResult:
    url: str
    method: str
    stages: list[StageResult] = field(default_factory=list)
    stopped_reason: str = ""
    best_throughput: float = 0.0
    best_workers: int = 0
    total_requests: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            **branding.JSON,
            "url": self.url,
            "method": self.method,
            "stopped_reason": self.stopped_reason,
            "best_throughput_rps": round(self.best_throughput, 1),
            "best_at_workers": self.best_workers,
            "total_requests": self.total_requests,
            "stages": [s.to_dict() for s in self.stages],
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Capacity test of {self.url}",
            "",
            branding.MARKDOWN,
            "",
            f"Method: {self.method}. This test raises load in stages and stops when the server shows strain.",
            "",
            "| Users | Requests | Errors | Throughput (req/s) | p50 ms | p95 ms | p99 ms |",
            "|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for s in self.stages:
            lines.append(
                f"| {s.workers} | {s.requests} | {s.errors} ({s.error_rate*100:.0f}%) | "
                f"{s.throughput:.1f} | {s.p50_ms:.0f} | {s.p95_ms:.0f} | {s.p99_ms:.0f} |"
            )
        lines += [
            "",
            f"**Highest steady throughput:** {self.best_throughput:.1f} requests per second, at {self.best_workers} "
            "simultaneous users, while the error rate stayed low.",
            "",
            f"**Test ended because:** {self.stopped_reason}",
            "",
            "A capacity test shows where a system starts to struggle so you can fix it before real traffic does. "
            "It is not proof of a vulnerability.",
        ]
        return "\n".join(lines) + "\n"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[k]


def _run_stage(client: HttpClient, plan: LoadPlan, workers: int, budget_left: int) -> StageResult:
    latencies: list[float] = []
    status_counts: dict[int, int] = {}
    lock = threading.Lock()
    deadline = time.monotonic() + plan.stage_seconds
    stop = threading.Event()
    throttling_seen = threading.Event()  # 429/503: the server itself asks us to slow down
    sent = [0]

    def worker() -> None:
        while not stop.is_set() and time.monotonic() < deadline:
            with lock:
                if sent[0] >= budget_left:
                    return
                sent[0] += 1
            try:
                resp = client.request(plan.method, plan.url, headers=plan.headers or None, identity=plan.identity or None, timeout=plan.timeout, throttle=False)
            except TestingStopped:
                stop.set()
                return
            with lock:
                latencies.append(resp.elapsed_ms)
                status_counts[resp.status] = status_counts.get(resp.status, 0) + 1
            if resp.status in (429, 503):
                throttling_seen.set()

    started = time.monotonic()
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(plan.stage_seconds + plan.timeout + 5)
    elapsed = time.monotonic() - started

    requests = sum(status_counts.values())
    errors = sum(n for code, n in status_counts.items() if code == 0 or code >= 500)
    result = StageResult(
        workers=workers,
        seconds=elapsed,
        requests=requests,
        errors=errors,
        status_counts=status_counts,
        throughput=requests / elapsed if elapsed > 0 else 0.0,
        p50_ms=_percentile(latencies, 50),
        p95_ms=_percentile(latencies, 95),
        p99_ms=_percentile(latencies, 99),
        max_ms=max(latencies) if latencies else 0.0,
    )
    result._throttling_seen = throttling_seen.is_set()  # type: ignore[attr-defined]
    return result


def run_load(policy: ScopePolicy, plan: LoadPlan, log: Callable[[str], None] = lambda m: None) -> LoadResult:
    """Run a staged capacity test. Raises ScopeViolation when permission or capability is missing."""
    plan = plan.normalised()
    guard = ScopeGuard(policy, active=True)
    if not guard.allows("load"):
        raise ScopeViolation(
            "load testing needs the 'load' capability. A public disclosure program (VDP/bug bounty) never grants it: "
            "load testing is only for systems you own or are contracted to test. For your own system set 'authorized': true "
            "(a government system also needs program.type owner/contract with program.testing 'intrusive', or \"load\" in program.allow)."
        )
    if plan.method not in SAFE_METHODS and not guard.allows("state_change"):
        raise ScopeViolation(f"{plan.method} can change data, so it needs the 'state_change' capability; use GET/HEAD or raise the permission.")
    guard.check(plan.url)  # allowlist, SSRF/metadata block, exclusions
    guard.check_resolution((urlsplit(plan.url).hostname or "").lower())
    guard.ensure_open()  # refuse before we start if outside the agreed window

    client = HttpClient(guard, retries=0)
    result = LoadResult(url=plan.url, method=plan.method)
    baseline_p95 = 0.0
    log(f"capacity test of {plan.method} {plan.url}: stages {list(plan.ramp)} users, {plan.stage_seconds:g}s each; stops on strain")

    for workers in plan.ramp:
        budget_left = MAX_TOTAL_REQUESTS - result.total_requests
        if budget_left <= 0:
            result.stopped_reason = f"reached the overall ceiling of {MAX_TOTAL_REQUESTS} requests"
            break
        try:
            stage = _run_stage(client, plan, workers, budget_left)
        except TestingStopped as exc:
            result.stopped_reason = str(exc)
            break
        result.stages.append(stage)
        result.total_requests += stage.requests
        log(f"  {workers:>3} users: {stage.throughput:7.1f} req/s, errors {stage.error_rate*100:4.0f}%, p95 {stage.p95_ms:6.0f} ms")

        if baseline_p95 == 0.0 and stage.p95_ms > 0:
            baseline_p95 = stage.p95_ms
        if stage.error_rate <= plan.max_error_rate:
            if stage.throughput > result.best_throughput:
                result.best_throughput, result.best_workers = stage.throughput, workers

        if guard.stop_reason:
            result.stopped_reason = guard.stop_reason
            break
        if getattr(stage, "_throttling_seen", False):
            result.stopped_reason = f"the server returned 429/503 at {workers} users (it asked us to slow down)"
            break
        if stage.error_rate > plan.max_error_rate:
            result.stopped_reason = f"the error rate rose to {stage.error_rate*100:.0f}% at {workers} users (above the {plan.max_error_rate*100:.0f}% limit)"
            break
        if baseline_p95 and stage.p95_ms > baseline_p95 * plan.latency_spike and workers > plan.ramp[0]:
            result.stopped_reason = f"response time spiked to {stage.p95_ms:.0f} ms at {workers} users ({stage.p95_ms/baseline_p95:.0f}x the baseline)"
            break
    if not result.stopped_reason:
        result.stopped_reason = f"finished all {len(result.stages)} stages without the target showing strain"
    return result
