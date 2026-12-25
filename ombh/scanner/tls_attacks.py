"""Famous TLS attacks: Heartbleed, DROWN, Logjam, ROBOT, CRIME, ROCA and protocol downgrade.

Everything is asked with hand-made handshake messages, because modern TLS libraries refuse to speak
the old dialects. No session is ever decrypted. The Heartbleed test asks for one byte too many and
only looks at the length of the answer; the content is thrown away unread.
"""

from __future__ import annotations

import hashlib
import secrets
import socket
import struct
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..models import Finding
from .base import Check, ScanContext, register
from .infra import client_hello

_MODERN = [0xC02F, 0xC030, 0xC013, 0xC014, 0xC02B, 0xC02C, 0x009C, 0x009D, 0x002F, 0x0035, 0x0033, 0x0039, 0x000A]
_RSA_KEY_EXCHANGE = [0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0x000A]
_DHE = [0x009E, 0x009F, 0x0067, 0x006B, 0x0033, 0x0039, 0x0016]
_DHE_EXPORT = [0x0014, 0x0011]
_FALLBACK, _RENEGOTIATION = 0x5600, 0x00FF
_HEARTBEAT = struct.pack(">HHB", 15, 1, 1)
_LOW_VERSIONS = {"SSL 3.0": 0x0300, "TLS 1.0": 0x0301, "TLS 1.1": 0x0302}


# --- reading what the server says ------------------------------------------------------


@dataclass
class Hello:
    """What the server answered to a client hello."""

    version: int = 0
    cipher: int = 0
    compression: int = 0
    extensions: set[int] = field(default_factory=set)
    certificate: bytes = b""
    key_exchange: bytes = b""
    done: bool = False


class Wire:
    """One TCP connection that speaks TLS records."""

    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buffer = b""

    def __enter__(self) -> "Wire":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.sock.close()

    def _need(self, size: int) -> bytes:
        while len(self.buffer) < size:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed")
            self.buffer += chunk
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data

    def record(self) -> tuple[int, bytes]:
        kind, _version, size = struct.unpack(">BHH", self._need(5))
        return kind, self._need(size)

    def handshake(self, hello: bytes) -> Hello | None:
        """Send ``hello`` and read up to ServerHelloDone. None when the server refused."""
        self.sock.sendall(hello)
        answer, stream = Hello(), b""
        while not answer.done:
            try:
                kind, body = self.record()
            except OSError:
                break
            if kind != 0x16:
                break
            stream += body
            while len(stream) >= 4:
                size = int.from_bytes(stream[1:4], "big")
                if len(stream) < 4 + size:
                    break
                self._message(answer, stream[0], stream[4 : 4 + size])
                stream = stream[4 + size :]
        return answer if answer.version else None

    @staticmethod
    def _message(answer: Hello, kind: int, body: bytes) -> None:
        if kind == 2 and len(body) >= 38:
            answer.version = struct.unpack(">H", body[:2])[0]
            at = 35 + body[34]
            answer.cipher, answer.compression = struct.unpack(">HB", body[at : at + 3])
            at += 5
            while at + 4 <= len(body):
                number, size = struct.unpack(">HH", body[at : at + 4])
                answer.extensions.add(number)
                at += 4 + size
        elif kind == 11 and len(body) > 6:
            answer.certificate = body[6 : 6 + int.from_bytes(body[3:6], "big")]
        elif kind == 12:
            answer.key_exchange = body
        elif kind == 14:
            answer.done = True


def _der(data: bytes, at: int = 0) -> tuple[int, int, int]:
    """(tag, start of content, end of content) of the DER element at ``at``."""
    size, start = data[at + 1], at + 2
    if size & 0x80:
        count = size & 0x7F
        size, start = int.from_bytes(data[start : start + count], "big"), start + count
    return data[at], start, start + size


def rsa_key(certificate: bytes) -> tuple[int, int] | None:
    """(modulus, exponent) of an RSA certificate."""
    try:
        marker = certificate.find(bytes.fromhex("06092a864886f70d010101"))  # rsaEncryption
        if marker < 0:
            return None
        at = marker + 11
        while certificate[at] != 0x03:  # skip the NULL parameter up to the BIT STRING
            at = _der(certificate, at)[2]
        _, start, _ = _der(certificate, at)
        _, start, _ = _der(certificate, start + 1)
        _, n_start, n_end = _der(certificate, start)
        _, e_start, e_end = _der(certificate, n_end)
        return int.from_bytes(certificate[n_start:n_end], "big"), int.from_bytes(certificate[e_start:e_end], "big")
    except IndexError:
        return None


_ROCA_PRIMES = (11, 13, 17, 19, 37, 53, 61, 71, 73, 79, 97, 103, 107, 109, 127, 151, 157)


def has_roca_fingerprint(modulus: int) -> bool:
    """Keys made by the flawed Infineon library are always a power of 65537 modulo small primes (CVE-2017-15361)."""
    for prime in _ROCA_PRIMES:
        powers, value = set(), 1
        while value not in powers:
            powers.add(value)
            value = value * 65537 % prime
        if modulus % prime not in powers:
            return False
    return True


# --- the attacks ---------------------------------------------------------------------------


def heartbleed(host: str, port: int, timeout: float) -> bool:
    """Whether the server returns more bytes than a heartbeat message contained.

    The message carries four bytes and claims five. A fixed server ignores it. The single extra byte
    is never looked at or stored: only the length of the answer counts.
    """
    with Wire(host, port, timeout) as wire:
        hello = wire.handshake(client_hello(host, 0x0303, _MODERN, extra=_HEARTBEAT))
        if hello is None or not hello.done or 15 not in hello.extensions:
            return False
        message = b"\x01" + struct.pack(">H", 5) + b"ombh"
        wire.sock.sendall(b"\x18" + struct.pack(">HH", hello.version, len(message)) + message)
        try:
            kind, body = wire.record()
        except OSError:
            return False
        return kind == 0x18 and len(body) >= 8 and body[0] == 2 and struct.unpack(">H", body[1:3])[0] == 5


def speaks_sslv2(host: str, port: int, timeout: float) -> bool:
    ciphers = bytes.fromhex("0700c0" "050080" "030080" "010080" "060040" "040080" "020080")
    body = b"\x01\x00\x02" + struct.pack(">HHH", len(ciphers), 0, 16) + ciphers + secrets.token_bytes(16)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack(">H", 0x8000 | len(body)) + body)
            data = sock.recv(4096)
    except OSError:
        return False
    return len(data) > 11 and bool(data[0] & 0x80) and data[2] == 4 and data[5:7] == b"\x00\x02"


def dh_bits(key_exchange: bytes) -> int:
    """Size of the Diffie-Hellman prime in a ServerKeyExchange message."""
    if len(key_exchange) < 4:
        return 0
    size = struct.unpack(">H", key_exchange[:2])[0]
    return int.from_bytes(key_exchange[2 : 2 + size], "big").bit_length()


def _padded_secrets(modulus: int, version: int) -> dict[str, bytes]:
    """The five message shapes from the ROBOT paper. Only the first one is formatted correctly."""
    size = (modulus.bit_length() + 7) // 8
    good_version, wrong_version = struct.pack(">H", version), b"\x02\x02"
    noise = secrets.token_bytes(46).replace(b"\0", b"\1")
    fill = (hashlib.sha256(noise).digest() * (size // 32 + 2)).replace(b"\0", b"\1")

    def block(start: bytes, end: bytes) -> bytes:
        return start + fill[: size - len(start) - len(end)] + end

    return {
        "correct": block(b"\x00\x02", b"\x00" + good_version + noise),
        "wrong first bytes": block(b"\x41\x17", noise),
        "zero in the wrong place": block(b"\x00\x02", b"\x00\x11"),
        "no zero byte": block(b"\x00\x02", noise),
        "wrong version number": block(b"\x00\x02", b"\x00" + wrong_version + noise),
    }


def _robot_reaction(host: str, port: int, timeout: float, key: tuple[int, int], shape: str, full: bool) -> str:
    """What the server does after a client key exchange that contains the chosen message shape."""
    with Wire(host, port, timeout) as wire:
        hello = wire.handshake(client_hello(host, 0x0303, _RSA_KEY_EXCHANGE))
        if hello is None or not hello.done:
            return "handshake refused"
        modulus, exponent = key
        size = (modulus.bit_length() + 7) // 8
        secret = pow(int.from_bytes(_padded_secrets(modulus, 0x0303)[shape], "big"), exponent, modulus).to_bytes(size, "big")
        body = b"\x10" + struct.pack(">I", size + 2)[1:] + struct.pack(">H", size) + secret
        version = struct.pack(">H", hello.version)
        message = b"\x16" + version + struct.pack(">H", len(body)) + body
        if full:
            message += b"\x14" + version + b"\x00\x01\x01" + b"\x16" + version + b"\x00\x40" + secrets.token_bytes(64)
        wire.sock.settimeout(min(timeout, 2.5))
        try:
            wire.sock.sendall(message)
            seen = []
            while len(seen) < 3:
                kind, data = wire.record()
                seen.append(f"record {kind}" + (f" alert {data[1]}" if kind == 0x15 and len(data) == 2 else ""))
        except (TimeoutError, socket.timeout):
            seen.append("waits")
        except OSError as exc:
            seen.append("reset" if isinstance(exc, ConnectionResetError) else "closed")
        return ", ".join(seen)


def robot(host: str, port: int, timeout: float, key: tuple[int, int], acquire) -> dict[str, str]:
    """Reactions per message shape when they differ in a repeatable way, else an empty dict."""
    for full in (True, False):
        rounds = []
        for _ in range(2):
            reactions = {}
            for shape in _padded_secrets(key[0], 0x0303):
                acquire()
                reactions[shape] = _robot_reaction(host, port, timeout, key, shape, full)
            if "handshake refused" in reactions.values():
                return {}
            rounds.append(reactions)
            if len(set(reactions.values())) == 1:
                break
        # "closed" and "reset" depend on timing inside the network stack, so that difference alone proves nothing.
        plain = [{k: v.replace("reset", "closed") for k, v in r.items()} for r in rounds]
        if len(plain) == 2 and plain[0] == plain[1] and len(set(plain[0].values())) > 1:
            return rounds[0]
    return {}


# --- the check --------------------------------------------------------------------------------


@register
class TlsAttackCheck(Check):
    name = "tls_attacks"
    bug_class = "crypto.tls_attack"
    risk = "active"
    order = 29
    description = "Named TLS attacks: Heartbleed (one byte, never stored), DROWN, Logjam, ROBOT, CRIME, ROCA keys, downgrade without protection, unsafe renegotiation"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.guard.policy.proxy:
            return []
        host = urlsplit(ctx.base_url).hostname or ""
        ports = []
        for origin in [ctx.client.origin(ctx.base_url), *ctx.extra.get("web_services", [])]:
            split = urlsplit(origin)
            if split.scheme == "https":
                ports.append(split.port or 443)
        return ctx.flat_map(lambda port: self._port(ctx, host, port), dict.fromkeys(ports))

    def _port(self, ctx: ScanContext, host: str, port: int) -> list[Finding]:
        ctx.guard.check_port(host, port)
        url = f"https://{host}/" if port == 443 else f"https://{host}:{port}/"
        timeout = min(ctx.guard.policy.timeout, 5.0)
        findings: list[Finding] = []

        def shake(version: int, ciphers: list[int], **more: bytes) -> Hello | None:
            ctx.guard.acquire()
            try:
                with Wire(host, port, timeout) as wire:
                    return wire.handshake(client_hello(host, version, ciphers, **more))
            except OSError:
                return None

        def add(*args: object, **more: object) -> None:
            findings.append(self._finding(url, *args, **more))  # type: ignore[arg-type]

        first = shake(0x0303, [*_MODERN, _RENEGOTIATION], compression=b"\x01\x00", extra=_HEARTBEAT)
        old = {name: shake(version, _MODERN) for name, version in _LOW_VERSIONS.items()}
        old = {name: hello for name, hello in old.items() if hello and hello.version == _LOW_VERSIONS[name]}

        if first and 15 in first.extensions:
            ctx.guard.acquire()
            try:
                bleeding = heartbleed(host, port, timeout)
            except OSError:
                bleeding = False
            if bleeding:
                add("heartbleed", "Heartbleed (CVE-2014-0160): the server hands out its memory", "critical",
                    "A heartbeat message with four bytes that claimed to have five was answered with five bytes. The extra byte came from server memory. It was thrown away unread.",
                    "Passwords, session cookies and the private key of the certificate can be read from memory, without a trace in the logs.",
                    "Update OpenSSL (1.0.1g or newer), then replace the certificate and its key, and end all sessions.", "CWE-125", ["heartbleed", "cve-2014-0160"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        if first and first.compression == 1:
            add("crime", "CRIME (CVE-2012-4929): TLS compression is on", "medium", "The server agreed to compress the connection with DEFLATE.",
                "Somebody who can make a victim's browser send requests can work out session cookies from the size of the traffic.", "Turn off TLS compression.", "CWE-310", ["crime", "cve-2012-4929"])
        if first and first.version < 0x0304 and 0xFF01 not in first.extensions:
            add("renegotiation", "The server does not confirm safe renegotiation (CVE-2009-3555)", "low", "The answer has no renegotiation_info extension although the client asked for it.",
                "If renegotiation is on, somebody in the middle can put their own request in front of a victim's request.", "Update the TLS library, or turn off renegotiation.", "CWE-295", ["cve-2009-3555"], confidence="heuristic")

        ctx.guard.acquire()
        if speaks_sslv2(host, port, timeout):
            add("drown", "DROWN (CVE-2016-0800): the server still speaks SSL 2.0", "high", "The server answered an SSL 2.0 greeting.",
                "Recorded TLS traffic that used the same key can be decrypted, also traffic of other servers with this certificate.", "Turn off SSL 2.0 on every server that uses this certificate or key.", "CWE-326", ["drown", "cve-2016-0800"], "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N")

        self._diffie_hellman(shake, add)
        self._fallback(shake, add, first, old)
        certificate = (first.certificate if first else b"") or next((h.certificate for h in old.values()), b"")
        key = rsa_key(certificate)
        if key:
            self._key(ctx, host, port, timeout, shake, add, key)
        return findings

    @staticmethod
    def _diffie_hellman(shake, add) -> None:
        export = shake(0x0303, _DHE_EXPORT) or shake(0x0301, _DHE_EXPORT)
        normal = shake(0x0303, _DHE) or shake(0x0301, _DHE)
        weak = bool(export and export.cipher in _DHE_EXPORT)
        bits = dh_bits(normal.key_exchange) if normal and normal.cipher in _DHE else 0
        if weak or 0 < bits <= 1024:
            text = "The server accepts export-grade Diffie-Hellman (512 bits)." if weak else f"The server uses a Diffie-Hellman group of only {bits} bits."
            add("logjam", f"Logjam (CVE-2015-4000): weak Diffie-Hellman key exchange ({'512' if weak else bits} bits)", "high" if weak or bits < 1024 else "medium", text,
                "Somebody on the network path can break the key exchange and read the connection.", "Use ECDHE, or a Diffie-Hellman group of 2048 bits or more, and turn off EXPORT ciphers.", "CWE-326", ["logjam", "cve-2015-4000"])

    @staticmethod
    def _fallback(shake, add, first: Hello | None, old: dict[str, Hello]) -> None:
        if not first or not old:
            return
        name = next(iter(old))  # the oldest version that is accepted
        if first.version <= _LOW_VERSIONS[name]:
            return
        again = shake(_LOW_VERSIONS[name], [*_MODERN, _FALLBACK])
        if again and again.version == _LOW_VERSIONS[name]:
            add("downgrade", f"Connections can be pushed down to {name} (no downgrade protection)", "medium" if name == "SSL 3.0" else "low",
                f"The server accepts {name} even when the client says that it only tries it because a better version failed (TLS_FALLBACK_SCSV).",
                "Somebody on the network path can force an old version and then use its weaknesses, such as POODLE.", "Turn off old versions and update the TLS library.", "CWE-757", ["downgrade", *(["poodle"] if name == "SSL 3.0" else [])])

    @staticmethod
    def _key(ctx: ScanContext, host: str, port: int, timeout: float, shake, add, key: tuple[int, int]) -> None:
        bits = key[0].bit_length()
        if has_roca_fingerprint(key[0]):
            add("roca", "ROCA (CVE-2017-15361): the certificate key was made by a flawed chip library", "high", f"The {bits}-bit RSA key has the pattern of the Infineon library that makes breakable keys.",
                "The private key can be calculated from the public key, for some sizes at low cost.", "Make a new key on a device without this flaw, and replace the certificate.", "CWE-338", ["roca", "cve-2017-15361"])
        if bits < 2048:
            add("small-key", f"The certificate uses a short RSA key ({bits} bits)", "high" if bits <= 1024 else "medium", f"The key has {bits} bits. NIST asks for 2048 or more.",
                "A key this short can be broken by a well-funded attacker.", "Use an RSA key of 2048 bits or more, or an ECDSA key.", "CWE-326", ["weak-key"])
        hello = shake(0x0303, _RSA_KEY_EXCHANGE)
        if not hello or hello.cipher not in _RSA_KEY_EXCHANGE:
            return
        try:
            reactions = robot(host, port, timeout, key, ctx.guard.acquire)
        except OSError:
            return
        if reactions:
            shown = "; ".join(f"{shape}: {what}" for shape, what in reactions.items())
            add("robot", "ROBOT: the server tells whether RSA padding was correct", "high", f"Five differently formatted key messages got different reactions, twice in a row the same way ({shown}).",
                "An attacker can decrypt recorded connections, or sign messages with the server's private key.", "Turn off ciphers that start with TLS_RSA, and update the TLS software.", "CWE-203", ["robot", "bleichenbacher", "cve-2017-13099"], "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N")

    def _finding(self, url: str, key: str, title: str, severity: str, text: str, impact: str, fix: str, cwe: str, tags: list[str], vector: str = "", confidence: str = "confirmed") -> Finding:
        return Finding(
            title=title, bug_class=f"{self.bug_class}.{key.replace('-', '_')}", severity=severity, url=url, parameter=key, confidence=confidence, description=text, impact=impact,
            remediation=fix, cwe=cwe, cvss_vector=vector, evidence=[{"notes": text}], tags=["tls", "crypto", *tags],
        )
