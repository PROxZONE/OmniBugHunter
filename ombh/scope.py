"""Scope guard: authorization gate, allowlist, exclusions, rate limit and request budget.

Every HTTP request made by the engine passes through ``ScopeGuard.check()`` and
``ScopeGuard.acquire()``. Nothing is sent to a host the engagement scope file does not
explicitly list. URLs are compared in canonical form, so dot segments, percent-encoding,
duplicate slashes, ``;params`` or letter case cannot be used to slip past an exclusion.
"""

from __future__ import annotations

import difflib
import fnmatch
import ipaddress
import json
import socket
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse


class ScopeViolation(RuntimeError):
    """Raised when a request falls outside the authorized engagement scope."""


class BudgetExceeded(RuntimeError):
    """Raised when the engagement request budget is exhausted."""


class TestingStopped(BudgetExceeded):
    """Raised once testing must stop early: unhealthy target, closed window or sensitive data."""

    __test__ = False  # keep pytest from collecting this exception as a test class


METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",  # AWS, Azure, GCP, DigitalOcean, OpenStack
        "169.254.170.2",  # AWS ECS task credentials
        "100.100.100.200",  # Alibaba Cloud
        "192.0.0.192",  # Oracle Cloud
        "fd00:ec2::254",  # AWS IMDS over IPv6
        "metadata.google.internal",
        "metadata.goog",
    }
)
# A misspelled safety field must stop the scan instead of being ignored.
_SAFETY_FIELDS = ("exclude", "authorized", "max_rps", "max_requests", "program", "window", "targets", "allow_local")
# This many network failures in a row means the target is down or blocking us: stop, do not hammer it.
MAX_CONSECUTIVE_FAILURES = 25
MAX_BACKOFF_SECONDS = 60.0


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
    # Sent with every request, e.g. {"X-Bug-Bounty": "my-handle"} when a program asks for it.
    headers: dict[str, str] = field(default_factory=dict)
    # Added to the User-Agent so the target's security team can reach you.
    contact: str = ""
    # Which permission covers this test: type (vdp|bug_bounty|contract|owner), policy_url, reference, report_to, testing.
    program: dict[str, Any] = field(default_factory=dict)
    # Agreed test window: not_before / not_after (ISO 8601), hours ("22-06"), utc_offset_minutes.
    window: dict[str, Any] = field(default_factory=dict)
    # Out-of-band listener you control, for blind bugs: host, http_port, dns_port, bind.
    oob: dict[str, Any] = field(default_factory=dict)
    workers: int = 4
    # Route traffic through an intercepting proxy such as Burp or ZAP, e.g. "http://127.0.0.1:8080".
    proxy: str = ""
    verify_tls: bool = True
    # Other ports of the same hosts you may test: a list such as [22, 8080, 8443] or "common". Empty = none.
    ports: list[int] | str = field(default_factory=list)

    def __post_init__(self) -> None:
        self.warnings: list[str] = []
        if isinstance(self.ports, str) and self.ports not in ("", "common"):
            raise ScopeViolation("ports must be a list of numbers or \"common\"")

    def port_list(self) -> tuple[int, ...]:
        if self.ports == "common":
            return COMMON_PORTS
        return tuple(int(p) for p in self.ports if 0 < int(p) < 65536)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScopePolicy":
        known = set(cls.__dataclass_fields__)
        unknown = [k for k in data if k not in known and not k.startswith(("_", "$", "comment"))]
        for key in unknown:
            close = difflib.get_close_matches(key.lower(), _SAFETY_FIELDS, n=1, cutoff=0.8)
            if close:
                raise ScopeViolation(f"unknown field {key!r} in the scope file; did you mean {close[0]!r}?")
        policy = cls(**{k: v for k, v in data.items() if k in known})
        policy.warnings = [f"unknown scope field ignored: {k}" for k in unknown]
        return policy

    @classmethod
    def load(cls, path: str | Path) -> "ScopePolicy":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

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
            "program": self.program,
            "ports": self.ports,
        }


# --- canonical forms ---------------------------------------------------------


def canonical_path(path: str) -> str:
    """The path a server could end up serving after decoding and normalising ``path``."""
    current = path or "/"
    for _ in range(4):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    segments: list[str] = []
    for raw in current.replace("\\", "/").split("/"):
        segment = raw.split(";", 1)[0]
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    out = "/" + "/".join(segments)
    return out + "/" if current.endswith("/") and out != "/" else out


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an address in any spelling a resolver accepts (127.1, 2130706433, 0x7f.0.0.1, ::ffff:1.2.3.4)."""
    host = host.strip("[]").rstrip(".").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(host)))
        except (OSError, ValueError):
            return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped or ip


def _ip_is_local(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_unspecified
        or ip.is_multicast
        or (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"))
    )


def _is_local_host(host: str) -> bool:
    name = host.lower().rstrip(".")
    if name == "localhost" or name.endswith((".localhost", ".local", ".internal", ".localdomain")):
        return True
    ip = _parse_ip(name)
    return ip is not None and _ip_is_local(ip)


def _is_metadata_host(host: str) -> bool:
    name = host.lower().strip("[]").rstrip(".")
    if name in METADATA_HOSTS:
        return True
    ip = _parse_ip(name)
    return ip is not None and str(ip) in METADATA_HOSTS


def _under(path: str, base: str) -> bool:
    return path == base or path.startswith(base + "/")


# Ports where web servers, app servers, databases and administration services usually listen.
COMMON_PORTS = (
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 591, 593, 636, 873, 993, 995, 1090, 1098, 1099, 1433, 1521,
    1883, 2049, 2181, 2375, 2376, 2379, 3000, 3128, 3306, 3389, 4443, 4444, 4567, 4848, 5000, 5005, 5432, 5555, 5601, 5672, 5900, 5984, 5985,
    5986, 6379, 6443, 7000, 7001, 7002, 7077, 7443, 7474, 7990, 8000, 8001, 8005, 8008, 8009, 8020, 8025, 8042, 8060, 8069, 8080, 8081, 8082,
    8083, 8084, 8085, 8086, 8088, 8089, 8090, 8091, 8161, 8180, 8200, 8280, 8443, 8500, 8529, 8761, 8787, 8800, 8834, 8880, 8888, 8983, 9000,
    9001, 9042, 9043, 9060, 9080, 9090, 9091, 9092, 9093, 9100, 9200, 9300, 9418, 9443, 9500, 9990, 9999, 10000, 10050, 10250, 10255, 11211,
    15672, 16010, 27017, 27018, 28017, 50000, 50070, 61616,
)


class _HostPattern:
    """Matches an origin exactly, or a wildcard like https://*.example.com."""

    def __init__(self, target: str) -> None:
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"invalid target URL in scope: {target!r}")
        self.scheme = parsed.scheme
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        host = parsed.hostname.lower().rstrip(".")
        self.wildcard = host.startswith("*.")
        self.host = host[2:] if self.wildcard else host
        self.base_path = canonical_path(parsed.path).rstrip("/")

    def covers_host(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return host.endswith("." + self.host) if self.wildcard else host == self.host

    def matches(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        if parsed.scheme != self.scheme:
            return False
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False
        if port != self.port:
            return False
        host = parsed.hostname.lower().rstrip(".")
        if self.wildcard:
            if not host.endswith("." + self.host):
                return False
        elif host != self.host:
            return False
        if self.base_path:
            # Both readings must stay inside: what was written and what the server may resolve it to.
            if not _under(parsed.path, self.base_path) or not _under(canonical_path(parsed.path), self.base_path):
                return False
        return True


def _exclusion_hit(pattern: str, url: str) -> bool:
    parsed = urlparse(url)
    want = pattern.strip()
    if not want:
        return False
    if want.startswith("/"):
        low = want.lower()
        variants = {parsed.path.lower(), unquote(parsed.path).lower(), canonical_path(parsed.path).lower()}
        base = canonical_path(want).lower()
        return any(v.startswith(low) or v.startswith(base) for v in variants)
    host = (parsed.hostname or "").lower().rstrip(".")
    if want.startswith("*."):
        return fnmatch.fnmatch(host, want.lower())
    canonical = f"{parsed.scheme}://{parsed.netloc}{canonical_path(parsed.path)}?{unquote(parsed.query)}"
    return any(want.lower() in text.lower() for text in (url, unquote(url), canonical))


class ScopeGuard:
    def __init__(self, policy: ScopePolicy, active: bool = False) -> None:
        if policy.authorized is not True:
            raise ScopeViolation(
                "scope file has authorized=false. Only test targets you own or have "
                "written permission to test (bug-bounty program scope, signed engagement)."
            )
        if not policy.authorization_note.strip():
            raise ScopeViolation("scope file needs an authorization_note describing your permission.")
        self.policy = policy
        self.active = active
        self._targets = [_HostPattern(t) for t in policy.targets]
        from .gov.policy import effective_limits  # imported here: gov.policy needs ScopeViolation from this module

        self.limits = effective_limits(policy)
        self._ports = frozenset(policy.port_list())
        self._lock = threading.Lock()
        self._requests_made = 0
        self._min_interval = 1.0 / self.limits.max_rps if self.limits.max_rps > 0 else 0.0
        self._next_slot = 0.0
        self._failures = 0
        self._stopped = ""
        self._resolved: dict[str, str] = {}

    # --- validation ---------------------------------------------------------

    def check(self, url: str) -> None:
        try:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
        except ValueError as exc:
            raise ScopeViolation(f"invalid URL: {url}") from exc
        if parsed.scheme not in ("http", "https"):
            raise ScopeViolation(f"only http/https URLs are allowed: {url}")
        if parsed.username or parsed.password or "@" in parsed.netloc:
            raise ScopeViolation("credentials in URLs are not allowed")
        if not host:
            raise ScopeViolation(f"URL has no host: {url}")
        if _is_metadata_host(host):
            raise ScopeViolation("cloud metadata endpoint is never a valid scan target")
        if not self.policy.allow_local and _is_local_host(host):
            raise ScopeViolation(f"local/private host blocked by scope policy: {host}")
        if not any(t.matches(url) for t in self._targets) and not self._on_allowed_port(parsed.scheme, host, parsed.port):
            raise ScopeViolation(f"URL is outside engagement scope: {url}")
        for pattern in self.policy.exclude:
            if _exclusion_hit(pattern, url):
                kind = "path" if pattern.startswith("/") else "pattern"
                raise ScopeViolation(f"URL matches excluded {kind} {pattern}: {url}")

    def _on_allowed_port(self, scheme: str, host: str, port: int | None) -> bool:
        port = port or (443 if scheme == "https" else 80)
        covering = [t for t in self._targets if t.covers_host(host)]
        # ``ports`` adds other ports. It never widens a target that names a folder on this same port.
        return bool(covering) and self.allows("network") and port in self._ports and all(t.port != port for t in covering)

    def check_port(self, host: str, port: int) -> None:
        """Whether a direct connection to ``host:port`` is covered. Used for services that do not speak HTTP."""
        host = host.lower()
        if _is_metadata_host(host):
            raise ScopeViolation("cloud metadata endpoint is never a valid scan target")
        if not self.policy.allow_local and _is_local_host(host):
            raise ScopeViolation(f"local/private host blocked by scope policy: {host}")
        own = any(t.covers_host(host) and t.port == port for t in self._targets)
        if not own and not self._on_allowed_port("tcp", host, port):
            raise ScopeViolation(f"port {port} of {host} is not listed under 'ports' in the scope file")
        self.check_resolution(host)

    def check_resolution(self, host: str) -> None:
        """Refuse an in-scope name whose DNS answer points at a private or metadata address."""
        if self.policy.allow_local or self.policy.proxy or _parse_ip(host) is not None:
            return
        verdict = self._resolved.get(host)
        if verdict is None:
            verdict = ""
            try:
                answers = {info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
            except (OSError, UnicodeError):
                answers = set()  # unresolvable here; the request itself reports the error
            for address in sorted(answers):
                ip = _parse_ip(address)
                if ip is not None and (_ip_is_local(ip) or str(ip) in METADATA_HOSTS):
                    verdict = str(ip)
                    break
            self._resolved[host] = verdict
        if verdict:
            raise ScopeViolation(f"{host} resolves to the private address {verdict}; set allow_local if that is intended")

    def allows(self, capability: str) -> bool:
        """Whether this engagement permits a kind of test: network, time_based, state_change, load or intrusive."""
        return capability in self.limits.capabilities

    # --- test window ---------------------------------------------------------

    def _outside_window(self, now: datetime | None = None) -> str:
        window = self.policy.window
        if not window:
            return ""
        now = now or datetime.now(timezone.utc)
        for key, wrong_side in (("not_before", lambda limit: now < limit), ("not_after", lambda limit: now > limit)):
            if window.get(key):
                limit = datetime.fromisoformat(str(window[key]).replace("Z", "+00:00"))
                if limit.tzinfo is None:
                    limit = limit.replace(tzinfo=timezone.utc)
                if wrong_side(limit):
                    return f"outside the agreed test window ({key} {window[key]})"
        if window.get("hours"):
            start, end = (int(part) for part in str(window["hours"]).split("-", 1))
            hour = (now.astimezone(timezone.utc) + timedelta(minutes=int(window.get("utc_offset_minutes", 0)))).hour
            inside = start <= hour < end if start < end else (hour >= start or hour < end)
            if not inside:
                return f"outside the agreed test hours ({window['hours']})"
        return ""

    # --- rate limit / budget -----------------------------------------------

    def ensure_open(self) -> None:
        """Raise if the test has been stopped or is outside the agreed window. No rate limit, no budget.

        Used by load testing, which keeps its own ceilings instead of the scanner's small per-request budget.
        """
        reason = self._stopped or self._outside_window()
        if reason:
            raise TestingStopped(reason)

    def acquire(self) -> None:
        self.ensure_open()
        while True:
            with self._lock:
                if self._requests_made >= self.limits.max_requests:
                    raise BudgetExceeded(
                        f"request budget of {self.limits.max_requests} exhausted; "
                        "raise max_requests in the scope file if the program allows it"
                    )
                now = time.monotonic()
                if now >= self._next_slot:
                    self._requests_made += 1
                    self._next_slot = now + self._min_interval
                    return
                wait = self._next_slot - now
            time.sleep(min(wait, 0.5))

    def note_result(self, status: int, retry_after: str = "") -> None:
        """Slow down when the server asks for it and stop when it no longer answers."""
        with self._lock:
            if status == 0:
                self._failures += 1
                if self._failures >= MAX_CONSECUTIVE_FAILURES and not self._stopped:
                    self._stopped = f"stopped after {self._failures} network failures in a row: the target is down or blocking us"
                return
            self._failures = 0
            if status in (429, 503) and (retry_after or status == 429):
                try:
                    delay = float(retry_after)
                except ValueError:
                    delay = 2.0
                self._next_slot = max(self._next_slot, time.monotonic() + min(max(delay, 0.0), MAX_BACKOFF_SECONDS))

    def stop(self, reason: str) -> None:
        """End the test early, e.g. because personal data was reached. Later requests raise TestingStopped."""
        self._stopped = self._stopped or reason

    @property
    def stop_reason(self) -> str:
        return self._stopped

    @property
    def requests_made(self) -> int:
        with self._lock:
            return self._requests_made

    def remaining(self) -> int:
        return max(0, self.limits.max_requests - self.requests_made)

    def identity_headers(self, name: str) -> dict[str, str]:
        ident = self.policy.identities.get(name)
        if not ident:
            raise KeyError(f"identity {name!r} not defined in scope file")
        return dict(ident.get("headers") or {})
