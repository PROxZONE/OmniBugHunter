"""Callback listener for blind bugs (SSRF, XXE, command injection, Log4Shell).

When the target runs on this machine a loopback listener is enough. For remote targets, set ``oob`` in
the scope file to a host name you control that points at this machine; nothing is sent to third parties.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .base import ScanContext

CANARY_BODY = b"ombh-canary-ok"


@dataclass(frozen=True)
class Ticket:
    id: str
    url: str
    dns_name: str
    note: str = ""


class OobListener:
    def __init__(self, host: str, bind: str = "127.0.0.1", http_port: int = 0, dns_port: int | None = None, public_ip: str = "") -> None:
        self.host = host
        self.hits: list[tuple[str, str]] = []
        self._lock = threading.Condition()
        listener = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self) -> None:
                size = min(int(self.headers.get("Content-Length") or 0), 4096)
                if size:
                    self.rfile.read(size)
                listener.record(self.path, f"HTTP {self.command} {self.path} from {self.client_address[0]} ({self.headers.get('User-Agent', 'no user agent')})")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(CANARY_BODY)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(CANARY_BODY)

            do_GET = do_POST = do_HEAD = do_PUT = _answer  # noqa: N815

            def log_message(self, *args) -> None:
                return

        self._server = ThreadingHTTPServer((bind, http_port), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        self._dns: socket.socket | None = None
        if dns_port:
            self._dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._dns.bind((bind, dns_port))
            self._answer_ip = public_ip
            threading.Thread(target=self._serve_dns, daemon=True).start()

    def record(self, text: str, detail: str) -> None:
        with self._lock:
            self.hits.append((text.lower(), detail))
            self._lock.notify_all()

    def ticket(self, note: str = "") -> Ticket:
        ident = secrets.token_hex(6)
        port = "" if self.port == 80 else f":{self.port}"
        return Ticket(ident, f"http://{self.host}{port}/{ident}", f"{ident}.{self.host}" if self._dns else "", note)

    def seen(self, ticket: Ticket) -> list[str]:
        with self._lock:
            return [detail for text, detail in self.hits if ticket.id in text]

    def wait(self, ticket: Ticket, seconds: float = 0.4) -> list[str]:
        deadline = time.monotonic() + seconds
        while True:
            hits = self.seen(ticket)
            left = deadline - time.monotonic()
            if hits or left <= 0:
                return hits
            with self._lock:
                self._lock.wait(min(left, 0.1))

    def _serve_dns(self) -> None:
        assert self._dns is not None
        while True:
            try:
                data, address = self._dns.recvfrom(512)
                labels, pos = [], 12
                while data[pos]:
                    labels.append(data[pos + 1 : pos + 1 + data[pos]].decode("ascii", "replace"))
                    pos += data[pos] + 1
                name = ".".join(labels)
                self.record(name, f"DNS lookup of {name} from {address[0]}")
                question = data[12 : pos + 5]
                try:
                    ip = ipaddress.IPv4Address(self._answer_ip).packed
                    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04" + ip
                    head = data[:2] + struct.pack(">HHHHH", 0x8580, 1, 1, 0, 0)
                except ValueError:
                    answer, head = b"", data[:2] + struct.pack(">HHHHH", 0x8583, 1, 0, 0, 0)
                self._dns.sendto(head + question + answer, address)
            except IndexError:
                continue
            except OSError:
                return

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._dns:
            self._dns.close()


def _target_is_this_machine(base_url: str) -> bool:
    host = urlsplit(base_url).hostname or ""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def listener_for(ctx: ScanContext) -> OobListener | None:
    """The scan's callback listener, started on first use. None when the target could not reach one."""
    with ctx.lock:  # checks run in parallel; only one listener may be started
        if "oob" not in ctx.extra:
            settings = ctx.guard.policy.oob
            listener = None
            if settings.get("host"):
                listener = OobListener(
                    settings["host"], settings.get("bind", "0.0.0.0"), int(settings.get("http_port", 0)),
                    int(settings["dns_port"]) if settings.get("dns_port") else None, settings.get("public_ip", ""),
                )
            elif _target_is_this_machine(ctx.base_url):
                listener = OobListener("127.0.0.1")
            ctx.extra["oob"] = listener
        return ctx.extra["oob"]


def close_listener(ctx: ScanContext) -> None:
    listener = ctx.extra.pop("oob", None)
    if listener:
        listener.close()
