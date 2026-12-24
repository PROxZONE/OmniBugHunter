"""Scanner framework: check base class, scan context and registry."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod  # noqa: F401  (abstractmethod is part of the public surface)
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, TypeVar

from ..http import HttpClient, Response
from ..models import Finding
from ..scope import BudgetExceeded, ScopeGuard, ScopeViolation

T = TypeVar("T")
R = TypeVar("R")

RISK_LEVELS = ("safe", "active", "intrusive")
DEPTHS = ("quick", "normal", "deep")


@dataclass
class DiscoveredEndpoint:
    method: str
    url: str
    params: list[str] = field(default_factory=list)
    # Known-good value per parameter. Tests start from these, so the application sees a valid request.
    form_fields: dict[str, str] = field(default_factory=dict)
    source: str = "crawl"
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    json: Any = None  # JSON body template
    path_params: dict[str, str] = field(default_factory=dict)  # name -> value used inside ``url``
    identity: str = ""  # identity from the scope file this endpoint was seen with
    secured: bool | None = None  # whether the API description says authentication is required


@dataclass
class DiscoveryResult:
    pages: list[str] = field(default_factory=list)
    endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    robots: list[str] = field(default_factory=list)
    responses: list[Response] = field(default_factory=list)  # crawled pages, reused by passive checks
    inline_scripts: list[tuple[str, str]] = field(default_factory=list)  # (page URL, script text)
    script_bodies: dict[str, str] = field(default_factory=dict)  # script URL -> text
    external: set[str] = field(default_factory=set)  # other origins referenced by the site
    specs: dict[str, dict[str, Any]] = field(default_factory=dict)  # URL -> parsed OpenAPI document
    seen_as: dict[str, dict[str, Response]] = field(default_factory=dict)  # identity -> URL -> response
    technologies: dict[str, str] = field(default_factory=dict)  # product -> version ("" when unknown)

    def find_endpoint(self, url: str) -> DiscoveredEndpoint | None:
        for ep in self.endpoints:
            if ep.url == url:
                return ep
        return None


@dataclass
class ScanContext:
    base_url: str
    client: HttpClient
    guard: ScopeGuard
    recipe: dict[str, Any] = field(default_factory=dict)
    discovery: DiscoveryResult = field(default_factory=DiscoveryResult)
    active: bool = False
    log: Callable[[str], None] = lambda msg: None
    extra: dict[str, Any] = field(default_factory=dict)
    intrusive: bool = False
    depth: str = "normal"  # quick | normal | deep: how many places and payloads are tried

    def __post_init__(self) -> None:
        self.halted: BudgetExceeded | None = None  # set when the budget ran out or testing had to stop
        self.lock = threading.Lock()

    @property
    def deep(self) -> bool:
        return self.depth == "deep"

    @property
    def quick(self) -> bool:
        return self.depth == "quick"

    def map(self, fn: Callable[[T], R], items: Iterable[T]) -> list[R]:
        """Run ``fn`` over ``items`` with the allowed number of workers.

        When the request budget runs out, the results so far are kept and ``halted`` is set,
        so a check still reports what it found.
        """
        todo = list(items)
        if self.halted or not todo:
            return []

        def guarded(item: T) -> tuple[bool, R | None]:
            if self.halted:
                return False, None
            try:
                return True, fn(item)
            except BudgetExceeded as exc:
                self.halted = exc
                return False, None
            except ScopeViolation:  # an address outside the agreed scope is skipped, never requested
                return False, None

        workers = min(self.guard.limits.workers, len(todo))
        if workers <= 1:
            results = [guarded(item) for item in todo]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(guarded, todo))
        return [value for done, value in results if done]  # type: ignore[misc]

    def flat_map(self, fn: Callable[[T], Iterable[R] | None], items: Iterable[T]) -> list[R]:
        return [value for chunk in self.map(fn, items) for value in (chunk or [])]


class Check(ABC):
    name: str = ""
    bug_class: str = ""
    # "safe" = reads pages like a visitor, "active" = sends attack probes,
    # "intrusive" = stores data or stresses the target, needs an explicit opt-in.
    risk: str = "safe"
    # Capabilities the engagement must allow (see gov.policy): time_based, state_change, load, intrusive.
    needs: tuple[str, ...] = ()
    description: str = ""
    order: int = 50  # lower numbers run first

    def run(self, ctx: ScanContext) -> list[Finding]:
        """Execute the check against the scan context and return findings."""
        return []


_REGISTRY: dict[str, type[Check]] = {}


def register(cls: type[Check]) -> type[Check]:
    if not cls.name:
        raise ValueError(f"{cls.__name__} has no check name")
    if cls.risk not in RISK_LEVELS:
        raise ValueError(f"{cls.name}: unknown risk level {cls.risk!r}")
    _REGISTRY[cls.name] = cls
    return cls


def get_checks(names: list[str] | None = None, active: bool = False, intrusive: bool = False) -> list[Check]:
    out: list[Check] = []
    for name, cls in _REGISTRY.items():
        if names and name not in names:
            continue
        if cls.risk == "active" and not active:
            continue
        if cls.risk == "intrusive" and not (active and intrusive):
            continue
        out.append(cls())
    return sorted(out, key=lambda check: check.order)


def all_check_names() -> list[str]:
    return sorted(_REGISTRY)


def check_catalog() -> list[dict[str, Any]]:
    """Name, risk and purpose of every registered check, for ``ombh checks`` and the docs."""
    return [
        {"name": n, "bug_class": c.bug_class, "risk": c.risk, "needs": list(c.needs), "description": c.description}
        for n, c in sorted(_REGISTRY.items())
    ]
