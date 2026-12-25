"""HTTP request smuggling: two servers in a row that disagree about where a request ends.

The test only watches the clock. It sends a request that one reading finds complete and the other finds too
short. If the server behind the front end waits for bytes that never come, the two disagree. No second
request is hidden inside the first, so other visitors are never affected.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..models import Finding
from .base import Check, ScanContext, register

_WAIT = 6.0  # seconds without an answer that count as "waiting"
_PLAIN = ("Transfer-Encoding: chunked",)
# Ways to write the header that some servers read and others skip.
_HIDDEN = (
    "Transfer-Encoding : chunked", "Transfer-Encoding: xchunked", "Transfer-Encoding:\tchunked", "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity",
    "X: x\nTransfer-Encoding: chunked", "Transfer-Encoding\r\n : chunked", "Transfer-Encoding: \x0bchunked",
)


@dataclass
class Answer:
    status: int  # 0 = no answer
    seconds: float
    waited: bool = False


def exchange(ctx: ScanContext, url: str, header: str, length: int, body: bytes) -> Answer:
    """Send one hand-written POST and measure the time until the first byte of the answer."""
    wait = _WAIT
    ctx.guard.check(url)
    split = urlsplit(url)
    host, port = split.hostname or "", split.port or (443 if split.scheme == "https" else 80)
    ctx.guard.check_resolution(host)
    ctx.guard.acquire()
    path = (split.path or "/") + (f"?{split.query}" if split.query else "")
    head = f"POST {path} HTTP/1.1\r\nHost: {split.netloc}\r\nUser-Agent: {ctx.client.user_agent}\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\nContent-Length: {length}\r\n"
    head += "".join(f"{k}: {v}\r\n" for k, v in ctx.guard.policy.headers.items() if not set("\r\n") & set(f"{k}{v}"))
    data = (head + (header + "\r\n" if header else "") + "\r\n").encode("latin-1") + body
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=wait) as raw:
            sock = raw
            if split.scheme == "https":
                context = ssl.create_default_context()
                if not ctx.guard.policy.verify_tls:
                    context.check_hostname = False  # ombh: ignore[tls-verify-off]
                    context.verify_mode = ssl.CERT_NONE  # ombh: ignore[tls-verify-off]
                sock = context.wrap_socket(raw, server_hostname=host)
            started = time.monotonic()
            sock.sendall(data)
            sock.settimeout(wait)
            first = sock.recv(64)
    except (TimeoutError, socket.timeout):
        return Answer(0, time.monotonic() - started, waited=True)
    except OSError:
        return Answer(0, time.monotonic() - started)
    spent = time.monotonic() - started
    parts = first.split(b" ", 2)
    status = int(parts[1]) if first.startswith(b"HTTP/") and len(parts) > 1 and parts[1].isdigit() else 0
    return Answer(status, spent, waited=spent >= wait * 0.8 and status in (0, 408, 500, 502, 503, 504))


# name -> (Content-Length, body). A single server finishes both quickly: the first body is broken for a
# chunked reader and complete for a length reader, the second one ends before the leftover byte.
CL_TE = (6, b"3\r\nabc\r\nQ\r\n")
TE_CL = (6, b"0\r\n\r\nX")
# The same requests, but complete under both readings.
CL_TE_FULL = (13, b"3\r\nabc\r\n0\r\n\r\n")
TE_CL_FULL = (5, b"0\r\n\r\n")


@register
class SmugglingCheck(Check):
    name = "smuggling"
    bug_class = "http.request_smuggling"
    risk = "active"
    needs = ("time_based",)
    order = 80
    description = "HTTP request smuggling (CL.TE, TE.CL and hidden Transfer-Encoding headers) by timing only; never hides a request that could reach other visitors"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.guard.policy.proxy:
            return []  # the proxy would rewrite the request
        urls = [ctx.base_url, *(ep.url for ep in ctx.discovery.endpoints if ep.method == "POST")]
        by_path = dict.fromkeys(u.split("#")[0] for u in urls)
        for url in list(by_path)[: 1 if ctx.quick else 5 if ctx.deep else 2]:
            finding = self._probe(ctx, url)
            if finding:
                return [finding]  # one answer is enough: the servers in front are the same for the whole site
        return []

    def _probe(self, ctx: ScanContext, url: str) -> Finding | None:
        plain = exchange(ctx, url, "", 3, b"a=1")
        if plain.status == 0 or plain.seconds > _WAIT / 2:
            return None  # too slow by itself: time says nothing here
        for header in _PLAIN + (_HIDDEN if ctx.deep else _HIDDEN[:2]):
            # CL.TE goes first. The other test can leave a byte behind on servers that have the CL.TE problem.
            for kind, probe, full in (("CL.TE", CL_TE, CL_TE_FULL), ("TE.CL", TE_CL, TE_CL_FULL)):
                if self._waits(ctx, url, header, probe, full):
                    return self._finding(url, kind, header)
        return None

    @staticmethod
    def _waits(ctx: ScanContext, url: str, header: str, probe: tuple[int, bytes], full: tuple[int, bytes]) -> bool:
        if not exchange(ctx, url, header, *probe).waited:
            return False
        for _ in range(2):  # the complete request must be quick and the short one slow, twice more
            control = exchange(ctx, url, header, *full)
            if control.waited or control.seconds > _WAIT / 2 or not exchange(ctx, url, header, *probe).waited:
                return False
        return True

    def _finding(self, url: str, kind: str, header: str) -> Finding:
        front, back = ("Content-Length", "Transfer-Encoding") if kind == "CL.TE" else ("Transfer-Encoding", "Content-Length")
        shown = header.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t").replace("\x0b", "\\x0b")
        return Finding(
            title=f"HTTP request smuggling ({kind})", bug_class=self.bug_class, severity="high", url=url, method="POST", parameter=kind, confidence="likely",
            description=f"The front server uses {front} and the server behind it uses {back} to find the end of a request. A request that is complete for the first and too short for the second made the server wait more than {_WAIT:.0f} seconds, three times out of three, while the complete version was answered at once. Header used: {shown}",
            impact="An attacker can put their own request in front of the next visitor's request: steal sessions, poison the cache, or get around access rules of the front server.",
            remediation="Use HTTP/2 between all servers, or make the front server refuse requests that have both Content-Length and Transfer-Encoding. Update both servers.",
            cwe="CWE-444", cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
            evidence=[{"notes": f"{kind} timing test with header '{shown}': short request waited 3 of 3 times, complete request answered 2 of 2 times"}], tags=["smuggling", kind.lower()],
        )
