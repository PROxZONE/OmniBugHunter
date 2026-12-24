"""Small DNS client (stdlib only) for mail protection, takeover and zone checks."""

from __future__ import annotations

import ipaddress
import re
import secrets
import socket
import struct
from dataclasses import dataclass, field
from pathlib import Path

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "RRSIG": 46, "DNSKEY": 48, "CAA": 257, "AXFR": 252}
_NAMES = {v: k for k, v in TYPES.items()}
NXDOMAIN = 3


@dataclass
class Answer:
    code: int  # 0 = ok, 3 = name does not exist, -1 = no answer
    records: list[tuple[str, str, str]] = field(default_factory=list)  # (name, type, value)

    def values(self, kind: str) -> list[str]:
        return [value for _, record, value in self.records if record == kind]


def resolvers() -> list[str]:
    try:
        found = re.findall(r"(?m)^\s*nameserver\s+(\S+)", Path("/etc/resolv.conf").read_text())
    except OSError:
        found = []
    return found or ["1.1.1.1", "8.8.8.8"]


def build_query(name: str, kind: str, ident: int) -> bytes:
    labels = name.rstrip(".").encode("idna").split(b".") if name.strip(".") else []
    question = b"".join(bytes([len(part)]) + part for part in labels) + b"\0" + struct.pack(">HH", TYPES[kind], 1)
    # The OPT record asks for answers of up to 4096 bytes.
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 1) + question + b"\0" + struct.pack(">HHIH", 41, 4096, 0, 0)


def _read_name(data: bytes, pos: int) -> tuple[str, int]:
    labels, end, jumps = [], 0, 0
    while True:
        size = data[pos]
        if size & 0xC0 == 0xC0:
            end = end or pos + 2
            pos = struct.unpack(">H", data[pos : pos + 2])[0] & 0x3FFF
            jumps += 1
            if jumps > 40:
                raise ValueError("looping DNS name")
            continue
        pos += 1
        if not size:
            return ".".join(labels), end or pos
        labels.append(data[pos : pos + size].decode("latin-1"))
        pos += size


def parse_answer(data: bytes) -> Answer:
    _, flags, questions, answers, authority, _ = struct.unpack(">HHHHHH", data[:12])
    pos = 12
    for _ in range(questions):
        _, pos = _read_name(data, pos)
        pos += 4
    records = []
    for _ in range(answers + authority):
        name, pos = _read_name(data, pos)
        kind, _, _, size = struct.unpack(">HHIH", data[pos : pos + 10])
        pos += 10
        raw = data[pos : pos + size]
        label = _NAMES.get(kind, str(kind))
        if label in ("NS", "CNAME", "SOA"):
            value = _read_name(data, pos)[0]
        elif label == "MX":
            value = f"{struct.unpack('>H', raw[:2])[0]} {_read_name(data, pos + 2)[0]}"
        elif label == "TXT":
            chunks, i = [], 0
            while i < len(raw):
                chunks.append(raw[i + 1 : i + 1 + raw[i]])
                i += 1 + raw[i]
            value = b"".join(chunks).decode("utf-8", "replace")
        elif label in ("A", "AAAA"):
            value = str(ipaddress.ip_address(raw))
        elif label == "CAA":
            value = f"{raw[2 : 2 + raw[1]].decode('latin-1')} {raw[2 + raw[1] :].decode('latin-1')}"
        else:
            value = raw.hex()
        records.append((name.lower(), label, value))
        pos += size
    return Answer(flags & 0xF, records)


def _over_tcp(server: str, port: int, packet: bytes, timeout: float) -> bytes:
    with socket.create_connection((server, port), timeout=timeout) as sock:
        sock.sendall(struct.pack(">H", len(packet)) + packet)
        head = sock.recv(2, socket.MSG_WAITALL)
        return sock.recv(struct.unpack(">H", head)[0], socket.MSG_WAITALL) if len(head) == 2 else b""


def query(name: str, kind: str, servers: list[str] | None = None, port: int = 53, timeout: float = 3.0) -> Answer:
    ident = secrets.randbelow(65536)
    packet = build_query(name, kind, ident)
    for server in servers or resolvers():
        try:
            family = socket.AF_INET6 if ":" in server else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.connect((server, port))
                sock.send(packet)
                data = sock.recv(8192)
            if len(data) > 3 and data[2] & 0x02:  # answer was cut off
                data = _over_tcp(server, port, packet, timeout)
            if len(data) >= 12 and struct.unpack(">H", data[:2])[0] == ident:
                return parse_answer(data)
        except (OSError, ValueError, IndexError, struct.error, UnicodeError):
            continue
    return Answer(-1)


def zone_transfer(zone: str, server: str, port: int = 53, timeout: float = 5.0) -> list[tuple[str, str, str]]:
    """Records a name server hands out for AXFR; empty when it refuses."""
    try:
        data = _over_tcp(server, port, build_query(zone, "AXFR", secrets.randbelow(65536)), timeout)
        answer = parse_answer(data) if len(data) >= 12 else Answer(-1)
    except (OSError, ValueError, IndexError, struct.error, UnicodeError):
        return []
    return answer.records if answer.code == 0 and len(answer.records) > 1 else []
