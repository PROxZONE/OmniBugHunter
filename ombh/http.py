"""Scope-guarded HTTP client with rate limiting, retries, timeouts and evidence capture."""

from __future__ import annotations

import gzip
import http.client
import json as _json
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import quote, urlencode, urljoin, urlparse, urlsplit

from . import __version__
from .models import redact_headers, redact_text
from .scope import BudgetExceeded, ScopeGuard, ScopeViolation  # noqa: F401  (re-exported for callers)

DEFAULT_USER_AGENT = f"OmniBugHunter/{__version__} (+authorized-security-testing)"
MAX_BODY_BYTES = 512 * 1024
# Characters that are legal in a request target; everything else is percent-encoded before sending.
_URL_SAFE = "%/:=&?~#+!$,;'@()*[]{}|\\^`<>\"-._"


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
    # One entry per Set-Cookie header. ``headers`` joins repeats with ", ", which breaks on Expires dates.
    set_cookies: list[str] = field(default_factory=list)
    raw: bytes = b""

    @property
    def ok(self) -> bool:
        return not self.error and 200 <= self.status < 400

    @property
    def json(self) -> Any:
        try:
            return _json.loads(self.body)
        except (ValueError, TypeError, RecursionError):
            return None

    @property
    def text(self) -> str:
        return self.body

    @property
    def content_type(self) -> str:
        return self.header("content-type").split(";", 1)[0].strip().lower()

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def evidence(self, notes: str = "", body: str | None = None) -> dict[str, Any]:
        """Redacted request/response pair for a report. ``body`` replaces the shown body, e.g. with a masked excerpt."""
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
                "body": redact_text(self.body if body is None else body, 800),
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


def _decode(data: bytes, headers: Any) -> tuple[bytes, str]:
    """Undo Content-Encoding and decode the body with the declared charset (UTF-8 when unknown)."""
    encoding = (headers.get("Content-Encoding") or "").lower() if headers else ""
    try:
        if encoding == "gzip":
            data = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, MAX_BODY_BYTES * 4)
        elif encoding == "deflate":
            data = zlib.decompressobj().decompress(data, MAX_BODY_BYTES * 4)
    except (zlib.error, gzip.BadGzipFile, EOFError):
        pass
    charset = (headers.get_content_charset() if headers and hasattr(headers, "get_content_charset") else None) or "utf-8"
    try:
        return data, data.decode(charset, errors="replace")
    except LookupError:
        return data, data.decode("utf-8", errors="replace")


def encode_multipart(fields: dict[str, str], files: dict[str, tuple[str, bytes, str]]) -> tuple[bytes, str]:
    boundary = "ombh" + secrets.token_hex(12)
    parts: list[bytes] = []
    for name, value in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    for name, (filename, content, ctype) in files.items():
        head = f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\nContent-Type: {ctype}\r\n\r\n'
        parts.append(head.encode() + content + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class HttpClient:
    def __init__(self, guard: ScopeGuard, retries: int = 1) -> None:
        self.guard = guard
        self.retries = retries
        # Called with every response, so passive analysis needs no extra requests.
        self.observers: list[Callable[[Response], None]] = []
        policy = guard.policy
        handlers: list[Any] = [_NoRedirect]
        if policy.proxy:
            handlers.append(urllib.request.ProxyHandler({"http": policy.proxy, "https": policy.proxy}))
        if not policy.verify_tls:
            context = ssl.create_default_context()
            # The owner of the scope file asked for this, for test systems with a self-made certificate.
            context.check_hostname = False  # ombh: ignore[tls-verify-off]
            context.verify_mode = ssl.CERT_NONE  # ombh: ignore[tls-verify-off]
            handlers.append(urllib.request.HTTPSHandler(context=context))
        self._opener = urllib.request.build_opener(*handlers)
        self.user_agent = DEFAULT_USER_AGENT + (f" contact={policy.contact}" if policy.contact else "")

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        json_body: Any = None,
        form: dict[str, str] | list[tuple[str, str]] | None = None,
        raw_body: str | bytes | None = None,
        files: dict[str, tuple[str, bytes, str]] | None = None,
        cookies: dict[str, str] | None = None,
        timeout: float | None = None,
        identity: str | None = None,
        follow_redirects: bool = False,
        max_redirects: int = 3,
        throttle: bool = True,
    ) -> Response:
        if params:
            visible_url = url + ("&" if "?" in url else "?") + urlencode(params, quote_via=quote)
        else:
            visible_url = url
        visible_url = quote(visible_url, safe=_URL_SAFE)
        self.guard.check(visible_url)
        self.guard.check_resolution((urlparse(visible_url).hostname or "").lower())

        hdrs: dict[str, str] = {"User-Agent": self.user_agent, "Accept": "*/*", **self.guard.policy.headers}
        if identity:
            hdrs.update(self.guard.identity_headers(identity))
        body_bytes: bytes | None = None
        if files is not None:
            body_bytes, ctype = encode_multipart(dict(form or {}), files)
            hdrs["Content-Type"] = ctype
        elif json_body is not None:
            body_bytes = _json.dumps(json_body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        elif form is not None:
            body_bytes = urlencode(form, quote_via=quote).encode()  # %20 is understood everywhere, '+' is not
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif raw_body is not None:
            body_bytes = raw_body.encode() if isinstance(raw_body, str) else raw_body
        if headers:
            hdrs.update(headers)
        if cookies:
            pairs = "; ".join(f"{k}={v}" for k, v in cookies.items())
            existing = next((hdrs.pop(k) for k in list(hdrs) if k.lower() == "cookie"), "")
            hdrs["Cookie"] = f"{existing}; {pairs}" if existing else pairs

        resp = self._send(method, visible_url, hdrs, body_bytes, timeout, throttle=throttle)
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
        throttle: bool = True,
    ) -> Response:
        timeout = timeout or self.guard.policy.timeout
        verb = method.upper()
        sent = {"url": url, "method": verb, "request_headers": dict(headers), "request_body": body.decode("utf-8", errors="replace") if body else ""}
        last_error = ""
        elapsed = 0.0
        for attempt in range(self.retries + 1):
            if throttle:
                self.guard.acquire()
            else:
                self.guard.ensure_open()  # load testing: keep the stop/window gate, skip the rate limit and budget
            # Timed per attempt and after the rate limiter, so waiting for a slot never looks like a slow server.
            started = time.monotonic()
            try:
                req = urllib.request.Request(url, data=body, headers=headers, method=verb)
                try:
                    stream = self._opener.open(req, timeout=timeout)
                except urllib.error.HTTPError as exc:
                    stream = exc
                with stream:
                    data = stream.read(MAX_BODY_BYTES) if stream.fp is not None else b""
                    elapsed = (time.monotonic() - started) * 1000
                    raw, text = _decode(data, stream.headers)
                    resp = Response(
                        status=stream.code or 0,
                        headers=_flatten_headers(stream.headers),
                        body=text,
                        elapsed_ms=elapsed,
                        set_cookies=(stream.headers.get_all("Set-Cookie") or []) if stream.headers else [],
                        raw=raw,
                        **sent,
                    )
                self.guard.note_result(resp.status, resp.header("retry-after"))
                for observer in self.observers:
                    observer(resp)
                return resp
            except (http.client.InvalidURL, UnicodeError) as exc:  # cannot be sent at all; retrying is pointless
                return Response(status=0, error=f"unsendable request: {exc}", **sent)
            except (urllib.error.URLError, http.client.HTTPException, socket.timeout, OSError) as exc:
                elapsed = (time.monotonic() - started) * 1000
                last_error = str(getattr(exc, "reason", "") or exc) or type(exc).__name__
                self.guard.note_result(0)
                if attempt < self.retries:
                    time.sleep(0.3 * (attempt + 1))
            except ValueError as exc:  # http.client refuses header values with control characters
                return Response(status=0, error=f"unsendable request: {exc}", **sent)
        return Response(status=0, elapsed_ms=elapsed, error=last_error or "request failed", **sent)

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
