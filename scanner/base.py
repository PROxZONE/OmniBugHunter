"""Scanner framework: check base class, scan context and registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable

from ..http import HttpClient
from ..models import Finding
from ..scope import ScopeGuard


@dataclass
class DiscoveredEndpoint:
    method: str
    url: str
    params: list[str] = field(default_factory=list)
    form_fields: dict[str, str] = field(default_factory=dict)
    source: str = "crawl"


@dataclass
class DiscoveryResult:
    pages: list[str] = field(default_factory=list)
    endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    robots: list[str] = field(default_factory=list)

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


class Check(ABC):
    name: str = ""
    bug_class: str = ""
    risk: str = "safe"  # "safe" = passive GET/HEAD, "active" = intrusive probes
    description: str = ""

    def run(self, ctx: ScanContext) -> list[Finding]:
        """Execute the check against the scan context and return findings."""
        return []


_REGISTRY: dict[str, type[Check]] = {}


def register(cls: type[Check]) -> type[Check]:
    if not cls.name:
        raise ValueError(f"{cls.__name__} has no check name")
    _REGISTRY[cls.name] = cls
    return cls


def get_checks(names: list[str] | None = None, active: bool = False) -> list[Check]:
    out: list[Check] = []
    for name, cls in _REGISTRY.items():
        if names and name not in names:
            continue
        if cls.risk == "active" and not active:
            continue
        out.append(cls())
    return out


def all_check_names() -> list[str]:
    return sorted(_REGISTRY)
