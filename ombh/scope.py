"""Scope guard: authorization gate, allowlist, exclusions, rate limit and request budget.

Every HTTP request made by the engine passes through ScopeGuard.deny()/allow().
Nothing is sent to a host the engagement scope file does not explicitly list.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class ScopeViolation(RuntimeError):
    """Raised when a request falls outside the authorized engagement scope."""


class BudgetExceeded(RuntimeError):
    """Raised when the engagement request budget is exhausted."""


@dataclass
class ScopePolicy:
    engagement: str
    targets: list[str]
    authorized: bool = False
    authorization_note: str = ""
    exclude: list[str] = field(default_factory=list)
    max_rps: float = 5.0
    max_requests: int = 1500
    timeout: float = 10.0
    allow_local: bool = False
    identities: dict[str, dict[str, Any]] = field(default_factory=dict)
    tokens: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "ScopePolicy":
        data = json.loads(Path(path).read_text())
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in data.items() if k in known})

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement": self.engagement,
            "targets": self.targets,
            "authorized": self.authorized,
            "authorization_note": self.authorization_note,
            "exclude": self.exclude,
            "max_rps": self.max_rps,
            "max_requests": self.max_requests,
            "timeout": self.timeout,
            "allow_local": self.allow_local,
        }


class _HostPattern:
    """Matches an origin exactly, or a wildcard like https://*.example.com."""

    def __init__(self, target: str) -> None:
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"invalid target URL in scope: {target!r}")
        self.scheme = parsed.scheme
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        host = parsed.hostname.lower()
        self.wildcard = host.startswith("*.")
        self.host = host[2:] if self.wildcard else host
        self.base_path = parsed.path.rstrip("/")

    def matches(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        if parsed.scheme != self.scheme:
            return False
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port != self.port:
            return False
        host = parsed.hostname.lower()
        if self.wildcard:
            if not host.endswith("." + self.host):
                return False
        elif host != self.host:
            return False
        if self.base_path and not parsed.path.startswith(self.base_path):
            return False
        return True


def _is_local_host(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved


class ScopeGuard:
    def __init__(self, policy: ScopePolicy, active: bool = False) -> None:
        if not policy.authorized:
            raise ScopeViolation(
                "scope file has authorized=false. Only test targets you own or have "
                "written permission to test (bug-bounty program scope, signed engagement)."
            )
        if not policy.authorization_note.strip():
            raise ScopeViolation("scope file needs an authorization_note describing your permission.")
        self.policy = policy
        self.active = active
        self._targets = [_HostPattern(t) for t in policy.targets]
        self._lock = threading.Lock()
        self._requests_made = 0
        self._min_interval = 1.0 / policy.max_rps if policy.max_rps > 0 else 0.0
        self._next_slot = 0.0

    # --- validation ---------------------------------------------------------

    def check(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ScopeViolation(f"only http/https URLs are allowed: {url}")
        if parsed.username or parsed.password:
            raise ScopeViolation("credentials in URLs are not allowed")
        host = (parsed.hostname or "").lower()
        if not host:
            raise ScopeViolation(f"URL has no host: {url}")
        if not self.policy.allow_local and _is_local_host(host):
            raise ScopeViolation(f"local/private host blocked by scope policy: {host}")
        if host in ("169.254.169.254", "metadata.google.internal"):
            raise ScopeViolation("cloud metadata endpoint is never a valid scan target")
        if not any(t.matches(url) for t in self._targets):
            raise ScopeViolation(f"URL is outside engagement scope: {url}")
        for pattern in self.policy.exclude:
            if pattern.startswith("/"):
                if parsed.path.startswith(pattern):
                    raise ScopeViolation(f"URL matches excluded path {pattern}: {url}")
            elif pattern in url:
                raise ScopeViolation(f"URL matches excluded pattern {pattern}: {url}")

    # --- rate limit / budget -----------------------------------------------

    def acquire(self) -> None:
        while True:
            with self._lock:
                if self._requests_made >= self.policy.max_requests:
                    raise BudgetExceeded(
                        f"request budget of {self.policy.max_requests} exhausted; "
                        "raise max_requests in the scope file if the program allows it"
                    )
                now = time.monotonic()
                if now >= self._next_slot:
                    self._requests_made += 1
                    self._next_slot = now + self._min_interval
                    return
                wait = self._next_slot - now
            time.sleep(min(wait, 0.5))

    @property
    def requests_made(self) -> int:
        with self._lock:
            return self._requests_made

    def remaining(self) -> int:
        return max(0, self.policy.max_requests - self.requests_made)

    def identity_headers(self, name: str) -> dict[str, str]:
        ident = self.policy.identities.get(name)
        if not ident:
            raise KeyError(f"identity {name!r} not defined in scope file")
        return dict(ident.get("headers") or {})
