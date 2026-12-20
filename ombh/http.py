"""Scope-guarded HTTP client with rate limiting, retries, timeouts and evidence capture."""

from __future__ import annotations

import json as _json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urljoin, urlparse, urlsplit

from .models import redact_headers, redact_text
from .scope import BudgetExceeded, ScopeGuard, ScopeViolation

DEFAULT_USER_AGENT = "OmniBugHunter/1.0 (+authorized-security-testing)"
MAX_BODY_BYTES = 512 * 1024


@dataclass
class Response:
    url: str
    method: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    elapsed_ms: float = 0.0
    error: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and 200 <= self.status < 400

    @property
    def json(self) -> Any:
        try:
            return _json.loads(self.body)
        except (ValueError, TypeError):
            return None

    @property
    def text(self) -> str:
        return self.body

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def evidence(self, notes: str = "") -> dict[str, Any]:
        return {
            "request": {
                "method": self.method,
                "url": redact_text(self.url, 600),
                "headers": redact_headers(self.request_headers),
                "body": redact_text(self.request_body, 600),
            },
            "response": {
                "status": self.status,
                "headers": redact_headers({k: redact_text(v, 200) for k, v in self.headers.items()}),
                "body": redact_text(self.body, 800),
            },
            "notes": notes,
            "elapsed_ms": round(self.elapsed_ms, 1),
        }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _flatten_headers(headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if not headers:
        return out
    for k, v in headers.items():
        key = k.lower()
        if key in out:
            out[key] = out[key] + ", " + v
        else:
            out[key] = v
    return out


class HttpClient:
    def __init__(self, guard: ScopeGuard, retries: int = 1) -> None:
        self.guard = guard
        self.retries = retries
        self._opener = urllib.request.build_opener(_NoRedirect)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        json_body: Any = None,
        form: dict[str, str] | None = None,
        raw_body: str | bytes | None = None,
        timeout: float | None = None,
        identity: str | None = None,
        follow_redirects: bool = False,
        max_redirects: int = 3,
    ) -> Response:
        if params:
            visible_url = url + ("&" if "?" in url else "?") + urlencode(params)
        else:
            visible_url = url
        self.guard.check(visible_url)

        hdrs: dict[str, str] = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*"}
        if identity:
            hdrs.update(self.guard.identity_headers(identity))
        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = _json.dumps(json_body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        elif form is not None:
            body_bytes = urlencode(form).encode()
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif raw_body is not None:
            body_bytes = raw_body.encode() if isinstance(raw_body, str) else raw_body
        if headers:
            hdrs.update(headers)

        resp = self._send(method, visible_url, hdrs, body_bytes, timeout)
        hops = 0
        while (
            follow_redirects
            and resp.status in (301, 302, 303, 307, 308)
            and resp.header("location")
            and hops < max_redirects
        ):
            next_url = urljoin(resp.url, resp.header("location"))
            try:
                self.guard.check(next_url)
            except ScopeViolation:
                return resp
            hops += 1
            next_method = "GET" if resp.status in (301, 302, 303) else method
            resp = self._send(next_method, next_url, hdrs, body_bytes if next_method != "GET" else None, timeout)
        return resp

    def _send(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float | None,
    ) -> Response:
        timeout = timeout or self.guard.policy.timeout
        started = time.monotonic()
        last_error = ""
        for attempt in range(self.retries + 1):
            self.guard.acquire()
            req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
            try:
                with self._opener.open(req, timeout=timeout) as r:
                    data = r.read(MAX_BODY_BYTES)
                    elapsed = (time.monotonic() - started) * 1000
                    return Response(
                        url=url,
                        method=method.upper(),
                        status=r.status,
                        headers=_flatten_headers(r.headers),
                        body=data.decode("utf-8", errors="replace"),
                        elapsed_ms=elapsed,
                        request_headers=dict(headers),
                        request_body=body.decode("utf-8", errors="replace") if body else "",
                    )
            except urllib.error.HTTPError as e:
                data = e.read(MAX_BODY_BYTES) if e.fp else b""
                elapsed = (time.monotonic() - started) * 1000
                return Response(
                    url=url,
                    method=method.upper(),
                    status=e.code,
                    headers=_flatten_headers(e.headers),
                    body=data.decode("utf-8", errors="replace"),
                    elapsed_ms=elapsed,
                    request_headers=dict(headers),
                    request_body=body.decode("utf-8", errors="replace") if body else "",
                )
            except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
                last_error = str(getattr(e, "reason", e))
                if attempt < self.retries:
                    time.sleep(0.3 * (attempt + 1))
        elapsed = (time.monotonic() - started) * 1000
        return Response(
            url=url,
            method=method.upper(),
            status=0,
            body="",
            elapsed_ms=elapsed,
            error=last_error or "request failed",
            request_headers=dict(headers),
            request_body=body.decode("utf-8", errors="replace") if body else "",
        )

    def get(self, url: str, **kw: Any) -> Response:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> Response:
        return self.request("POST", url, **kw)

    def post_json(self, url: str, payload: Any, **kw: Any) -> Response:
        return self.request("POST", url, json_body=payload, **kw)

    def post_form(self, url: str, fields: dict[str, str], **kw: Any) -> Response:
        return self.request("POST", url, form=fields, **kw)

    @staticmethod
    def origin(url: str) -> str:
        p = urlsplit(url)
        return f"{p.scheme}://{p.netloc}"
