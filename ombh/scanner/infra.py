"""Server checks: versions, open services on the allowed ports, and TLS."""

from __future__ import annotations

import ipaddress
import re
import secrets
import socket
import ssl
import struct
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable
from urllib.parse import urlsplit

from .. import intel
from ..http import Response
from ..intel.advisories import CPE, Advisories
from ..models import Finding
from .base import Check, ScanContext, register
from .versions import in_range

# --- server software ----------------------------------------------------------------


def fingerprint(ctx: ScanContext) -> dict[str, tuple[str, str]]:
    """Products seen in headers, cookies and page text: name -> (version, address)."""
    found: dict[str, tuple[str, str]] = {}
    products = intel.load("servers").get("products", {})
    responses = [*ctx.discovery.responses, *ctx.extra.get("service_responses", [])]
    for resp in responses:
        headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items() if k != "set-cookie")
        generator = re.search(r"<meta[^>]+generator[^>]+content=[\"']([^\"']+)", resp.body, re.I) if "html" in resp.content_type else None
        for key, product in products.items():
            matches = [re.search(p, headers) for p in product["headers"]]
            matches += [re.search(p, cookie) for p in product.get("cookies", []) for cookie in resp.set_cookies]
            if generator and product.get("meta"):
                matches.append(re.search(product["meta"], generator.group(1)))
            for match in filter(None, matches):
                version = (match.group(1) or "").strip(".") if match.groups() else ""
                if key not in found or (version and not found[key][0]):
                    found[key] = (version, resp.url)
    for key, version in ctx.discovery.technologies.items():
        if key in products and (key not in found or (version and not found[key][0])):
            found[key] = (version, ctx.extra.get("product_urls", {}).get(key, ctx.base_url))
    return found


def end_of_support(product: dict, version: str) -> tuple[str, str] | None:
    """(release line, last day) when the vendor no longer supports this version."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for line, day in product.get("eol", {}).items():
        if day < today and re.match(rf"{re.escape(line)}(?![0-9])", version):
            return line, day
    return None


@register
class ServerSoftwareCheck(Check):
    name = "server_software"
    bug_class = "component.vulnerable_server"
    risk = "safe"
    order = 35
    description = "Web server, app server and platform versions compared with known vulnerabilities, CISA's exploited list and end-of-support dates"

    def run(self, ctx: ScanContext) -> list[Finding]:
        products = intel.load("servers").get("products", {})
        findings = []
        with Advisories() as data:
            for key, (version, url) in fingerprint(ctx).items():
                findings += self._published(data, products[key], version, url)
        for key, (version, url) in fingerprint(ctx).items():
            ctx.discovery.technologies[key] = version or ctx.discovery.technologies.get(key, "")
            product = products[key]
            seen = " ".join(" ".join(r.headers.values()) for r in ctx.discovery.responses[:20])
            hits = []
            for low, high, cve, severity, text, *only in product["vulns"]:
                if version and in_range(version, low, high) and (not only or re.search(only[0], seen, re.I)):
                    hits.append((cve, severity, text, intel.exploited(cve)))
            if hits:
                findings.append(self._vulnerable(product["name"], version, url, hits))
            ended = end_of_support(product, version) if version else None
            if ended:
                findings.append(self._ended(product["name"], version, url, *ended))
            if product.get("kev") and not hits:
                known = intel.search_kev(vendor=product["kev"][0], product=product["kev"][1])
                if known:
                    findings.append(self._review(product["name"], version, url, known))
        return findings

    def _published(self, data: Advisories, product: dict, version: str, url: str) -> list[Finding]:
        """Everything the National Vulnerability Database lists for this version (after: ombh intel update --nvd)."""
        if version.count(".") < 1 or not data.db:
            return []
        hand_picked = {row[2] for row in product["vulns"]}
        hits = {h.id: h for name in product.get("cpe", []) for h in data.check(CPE, name, version) if h.id not in hand_picked}
        if not hits:
            return []
        rows = sorted(hits.values(), key=lambda h: (-h.score, h.id))
        exploited = [h.id for h in rows if intel.exploited(h.id)]
        return [Finding(
            title=f"{product['name']} {version}: {len(rows)} more published problem{'s' if len(rows) != 1 else ''} in the National Vulnerability Database",
            bug_class="component.published_problems", severity=rows[0].severity, url=url, parameter=f"{product['name']} {version}", confidence="heuristic",
            description=f"The server reports {product['name']} {version}. These problems are published for that version number. Many need a certain module or setting, and Linux distributions fix bugs without changing the number, so check each of them.",
            impact="Attack programs may be public." + (f" CISA lists {', '.join(exploited[:10])} as used in real attacks." if exploited else ""),
            remediation=f"Update {product['name']} to the newest supported version.", cwe="CWE-1395",
            evidence=[{"notes": "\n".join(f"{h.id} ({h.severity}, {h.score}): {h.title}" for h in rows[:25])}], tags=["component", *[h.id.lower() for h in rows[:25]]],
        )]

    def _vulnerable(self, name: str, version: str, url: str, hits: list) -> Finding:
        order = ("low", "medium", "high", "critical")
        worst = max((h[1] for h in hits), key=order.index)
        exploited = [h[0] for h in hits if h[3]]
        text = "; ".join(f"{cve}: {what}" + (" (used in real attacks)" if known else "") for cve, _, what, known in hits)
        return Finding(
            title=f"{name} {version} has {len(hits)} known vulnerabilit{'y' if len(hits) == 1 else 'ies'}",
            bug_class=self.bug_class,
            severity=worst,
            url=url,
            parameter=f"{name} {version}",
            confidence="likely",
            description=f"The server reports {name} {version}. By version number it is affected by: {text}. Linux distributions sometimes fix a bug without changing the number, so confirm the installed package.",
            impact="Attack programs for these problems are public." + (f" CISA lists {', '.join(exploited)} as used in real attacks." if exploited else ""),
            remediation=f"Update {name} to the newest supported version.",
            cwe="CWE-1395",
            evidence=[{"notes": f"{name} {version} reported at {url}"}],
            tags=["component", *[h[0].lower() for h in hits]],
        )

    def _ended(self, name: str, version: str, url: str, line: str, day: str) -> Finding:
        return Finding(
            title=f"{name} {version} no longer gets security updates (support ended {day})",
            bug_class="component.end_of_support",
            severity="high",
            url=url,
            parameter=f"{name} {version}",
            confidence="likely",
            description=f"The vendor stopped public security updates for the {line} release line on {day}. Paid extended support may still exist.",
            impact="New vulnerabilities in this version stay open for good.",
            remediation=f"Move to a supported release of {name}.",
            cwe="CWE-1104",
            evidence=[{"notes": f"{name} {version} reported at {url}"}],
            tags=["component", "end-of-support"],
        )

    def _review(self, name: str, version: str, url: str, known: list[dict]) -> Finding:
        newest = sorted(known, key=lambda k: k["added"], reverse=True)
        return Finding(
            title=f"{name}: check patch level against {len(known)} attacked vulnerabilities",
            bug_class="component.patch_review",
            severity="info",
            url=url,
            parameter=name,
            confidence="heuristic",
            description=f"{name}{' ' + version if version else ''} is used here. CISA lists {len(known)} vulnerabilities of this product that were used in real attacks. The newest: "
            + "; ".join(f"{k['cve']} ({k['added']}) {k['name']}" for k in newest[:5]) + ". This is a reminder to check, not a proven bug.",
            impact="Unpatched copies of this product are attacked regularly.",
            remediation=f"Compare the installed version with the vendor's fixes. List them with: ombh intel search {newest[0]['vendor']} {newest[0]['product']}",
            cwe="CWE-1395",
            evidence=[{"notes": f"{name} seen at {url}"}],
            tags=["component", "kev-review"],
        )


# --- services on other ports ------------------------------------------------------------


@dataclass
class Service:
    port: int
    kind: str  # http, https, redis, ssh ...
    banner: str = ""
    open_access: str = ""  # proof that no login is needed


# Harmless questions: they ask for a version or status and change nothing.
_PROBES: tuple[tuple[str, bytes, str, str], ...] = (
    ("redis", b"*1\r\n$4\r\nPING\r\n", r"\A\+PONG", r"\A-NOAUTH|\A-ERR.*(?:auth|AUTH)|\A-DENIED"),
    ("memcached", b"version\r\n", r"\AVERSION [\d.]+", r"(?!x)x"),
    ("zookeeper", b"srvr", r"\AZookeeper version", r"is not executed because it is not in the whitelist"),
    ("jdwp", b"JDWP-Handshake", r"\AJDWP-Handshake", r"(?!x)x"),
    ("rsync", b"@RSYNCD: 31.0\n#list\n", r"@RSYNCD: \d", r"(?!x)x"),
    ("mongodb", b"", "", ""),
    ("ajp", b"\x12\x34\x00\x01\x0a", r"\AAB\x00\x01\x09", r"(?!x)x"),
    ("rmi", b"JRMI\x00\x02\x4b", r"\A\x4e\x00", r"(?!x)x"),
)
_PORT_HINTS = {6379: "redis", 11211: "memcached", 2181: "zookeeper", 5005: "jdwp", 8000: "jdwp", 8787: "jdwp", 873: "rsync", 27017: "mongodb", 27018: "mongodb", 8009: "ajp", 1090: "rmi", 1098: "rmi", 1099: "rmi"}
_BANNERS = (("ssh", r"\ASSH-"), ("ftp", r"\A220[ -].*(?:FTP|FileZilla|vsFTPd|ProFTPD)|\A220-?.*\bftp\b"), ("smtp", r"\A220[ -].*(?:SMTP|ESMTP|mail)"), ("mysql", r"\A.\x00\x00\x00\x0a[\d.]+|is not allowed to connect to this (?:MySQL|MariaDB)"), ("pop3", r"\A\+OK"), ("imap", r"\A\* OK"), ("vnc", r"\ARFB \d"), ("telnet", r"\A\xff[\xfb-\xfe]"), ("rsync", r"\A@RSYNCD:"), ("amqp", r"\AAMQP"))
_BY_PORT = {445: "smb", 139: "smb", 135: "msrpc", 111: "rpcbind", 3389: "rdp", 1433: "mssql", 1521: "oracle-db", 5432: "postgresql", 3306: "mysql", 2049: "nfs", 389: "ldap", 636: "ldaps", 5985: "winrm", 5986: "winrm", 9042: "cassandra", 9100: "printer", 9300: "elasticsearch-node", 1883: "mqtt", 5672: "amqp", 61616: "activemq", 10050: "zabbix-agent", 9092: "kafka", 23: "telnet", 21: "ftp", 5900: "vnc", 53: "dns"}

# Service -> (severity when it answers without login, severity when it is only reachable from the internet, plain words)
_RISK = {
    "redis": ("critical", "medium", "Redis database"), "memcached": ("high", "medium", "Memcached"), "mongodb": ("critical", "medium", "MongoDB database"),
    "zookeeper": ("high", "medium", "ZooKeeper"), "jdwp": ("critical", "critical", "Java debugger (anyone can run code)"), "rsync": ("high", "medium", "rsync file service"),
    "ajp": ("high", "high", "Tomcat AJP connector (Ghostcat, CVE-2020-1938)"), "rmi": ("high", "medium", "Java RMI registry"), "ftp": ("medium", "low", "FTP server"),
    "telnet": ("high", "high", "Telnet (passwords travel unencrypted)"), "smb": ("high", "high", "Windows file sharing"), "rdp": ("high", "high", "Windows remote desktop"),
    "vnc": ("high", "high", "VNC remote desktop"), "mssql": ("high", "medium", "Microsoft SQL Server"), "oracle-db": ("high", "medium", "Oracle database"),
    "postgresql": ("high", "medium", "PostgreSQL database"), "mysql": ("high", "medium", "MySQL database"), "nfs": ("high", "high", "NFS file sharing"),
    "ldap": ("medium", "medium", "LDAP directory"), "winrm": ("high", "medium", "Windows remote management"), "msrpc": ("medium", "medium", "Windows RPC"),
    "rpcbind": ("medium", "medium", "RPC port mapper"), "cassandra": ("high", "medium", "Cassandra database"), "printer": ("medium", "medium", "Network printer"),
    "elasticsearch-node": ("high", "high", "Elasticsearch node port"), "mqtt": ("medium", "medium", "MQTT broker"), "amqp": ("medium", "low", "Message broker"),
    "activemq": ("high", "high", "ActiveMQ broker (CVE-2023-46604 target)"), "zabbix-agent": ("medium", "low", "Zabbix agent"), "kafka": ("high", "medium", "Kafka broker"),
}


def _talk(host: str, port: int, payload: bytes, timeout: float, *, first_wait: float = 0.0) -> bytes | None:
    """Connect, optionally wait for a greeting, send ``payload`` and read the answer. None = closed."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            data = b""
            if first_wait:
                sock.settimeout(first_wait)
                try:
                    data = sock.recv(1024)
                except (TimeoutError, socket.timeout):
                    pass
                if data:
                    return data
            if payload:
                sock.settimeout(timeout)
                sock.sendall(payload)
                try:
                    data = sock.recv(4096)
                except (TimeoutError, socket.timeout):
                    pass
            return data
    except OSError:
        return None


def _mongo_probe(host: str, port: int, timeout: float) -> tuple[bool, bool]:
    """(is MongoDB, lists databases without login)."""

    def ask(command: bytes) -> bytes:
        document = command + b"\x02$db\x00\x06\x00\x00\x00admin\x00"
        document = struct.pack("<i", len(document) + 5) + document + b"\x00"
        body = struct.pack("<I", 0) + b"\x00" + document
        return _talk(host, port, struct.pack("<iiii", 16 + len(body), 1, 0, 2013) + body, timeout) or b""

    if b"maxBsonObjectSize" not in ask(b"\x10hello\x00\x01\x00\x00\x00"):
        return False, False
    return True, b"totalSize" in ask(b"\x10listDatabases\x00\x01\x00\x00\x00")


def _tls_web(host: str, port: int, timeout: float) -> bool | None:
    """Whether the port speaks TLS (True), plain text (False) or is closed (None)."""
    context = ssl.create_default_context()
    # Only asks whether the port speaks TLS; nothing secret is sent.
    context.check_hostname = False  # ombh: ignore[tls-verify-off]
    context.verify_mode = ssl.CERT_NONE  # ombh: ignore[tls-verify-off]
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw, context.wrap_socket(raw, server_hostname=host):
            return True
    except ssl.SSLError:
        return False
    except OSError:
        return None


def smb_dialects(host: str, port: int, timeout: float) -> tuple[bool, bool]:
    """(accepts SMB 1, offers SMB 3.1.1 compression). Only the greeting is exchanged, no login and no file access."""
    old = b"\xffSMB\x72" + bytes(4) + b"\x18\x01\x28" + bytes(12) + b"\0\0\xff\xfe\0\0\0\0" + b"\0" + struct.pack("<H", 12) + b"\x02NT LM 0.12\0"
    answer = _talk(host, port, struct.pack(">I", len(old)) + old, timeout) or b""
    version_one = answer[4:9] == b"\xffSMB\x72" and len(answer) >= 39 and answer[37:39] != b"\xff\xff"
    contexts = struct.pack("<HHI", 1, 38, 0) + struct.pack("<HHH", 1, 32, 1) + secrets.token_bytes(32) + b"\0\0" + struct.pack("<HHI", 3, 10, 0) + struct.pack("<HHIH", 1, 0, 0, 1)
    header = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) + bytes(16)
    body = struct.pack("<HHHHI", 36, 1, 1, 0, 0x7F) + secrets.token_bytes(16) + struct.pack("<IHH", 104, 2, 0) + struct.pack("<H", 0x0311) + b"\0\0"
    new = header + body + contexts
    answer = _talk(host, port, struct.pack(">I", len(new)) + new, timeout) or b""
    compression = False
    if answer[4:8] == b"\xfeSMB" and len(answer) >= 136 and answer[72:74] == b"\x11\x03":
        count, at = struct.unpack("<H", answer[74:76])[0], 4 + struct.unpack("<I", answer[128:132])[0]
        for _ in range(count):
            if at + 8 > len(answer):
                break
            kind, size = struct.unpack("<HH", answer[at : at + 4])
            data = answer[at + 8 : at + 8 + size]
            compression = compression or (kind == 3 and len(data) >= 10 and data[8:10] != b"\0\0")
            at += 8 + size + (-size % 8)
    return version_one, compression


def rdp_without_nla(host: str, port: int, timeout: float) -> bool:
    """Whether remote desktop talks to clients that do not log in first (network level authentication is off)."""
    answer = _talk(host, port, bytes.fromhex("030000130ee000000000000100080001000000"), timeout) or b""
    if len(answer) < 11 or answer[0] != 3 or answer[5] != 0xD0:
        return False
    if len(answer) < 19:
        return True  # very old server: it does not know the question
    return answer[11] == 2 or (answer[11] == 3 and answer[15] == 2)  # 2 = TLS is not used here


def is_public(host: str) -> bool:
    try:
        return any(ipaddress.ip_address(info[4][0].split("%")[0]).is_global for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM))
    except (OSError, ValueError):
        return False


@register
class ServiceCheck(Check):
    name = "services"
    bug_class = "exposure.network_service"
    risk = "active"
    needs = ("network",)
    order = 15  # before the web checks, so consoles on other ports are tested too
    description = "Services on the ports listed in the scope file: web and app servers, databases, caches, remote administration, versions in greetings, SMB 1 and remote desktop without NLA (asks harmless questions only)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        ports = ctx.guard.policy.port_list()
        host = urlsplit(ctx.base_url).hostname or ""
        if not ports or ctx.guard.policy.proxy:
            return []
        own = urlsplit(ctx.base_url).port or (443 if ctx.base_url.startswith("https") else 80)
        services = [s for s in ctx.map(lambda p: self._identify(ctx, host, p), [p for p in ports if p != own]) if s]
        ctx.extra["services"] = services
        findings = []
        public = is_public(host)
        for service in services:
            if service.kind in ("http", "https"):
                shown = f"[{host}]" if ":" in host else host
                origin = f"{service.kind}://{shown}:{service.port}"
                ctx.extra.setdefault("web_services", []).append(origin)
                resp = ctx.client.get(origin + "/")
                if resp.status:
                    ctx.extra.setdefault("service_responses", []).append(resp)
            finding = self._finding(host, service, public)
            if finding:
                findings.append(finding)
            findings += self._version(host, service) + self._protocol(ctx, host, service)
        return findings

    def _version(self, host: str, service: Service) -> list[Finding]:
        """Known holes by the version in the greeting."""
        out = []
        for product in intel.load("servers").get("services", []):
            match = re.search(product["banner"], service.banner, re.I) if product["kind"] == service.kind else None
            hits = [v for v in product["vulns"] if match and in_range(match.group(1), v[0], v[1])]
            if not hits or not match:
                continue
            packaged = re.search(r"ubuntu|debian|deb\d|\bel\d|raspbian|freebsd", service.banner, re.I)
            text = "; ".join(f"{cve}: {what}" + (" (used in real attacks)" if intel.exploited(cve) else "") for _, _, cve, _, what in hits)
            worst = max((h[3] for h in hits), key=("low", "medium", "high", "critical").index)
            out.append(Finding(
                title=f"{product['name']} {match.group(1)} on port {service.port} has known vulnerabilities", bug_class="component.vulnerable_server", severity="medium" if packaged and worst != "medium" else worst,
                url=f"tcp://{host}:{service.port}", method="TCP", parameter=f"{product['name']} {match.group(1)}", confidence="heuristic" if packaged else "likely",
                description=f"The greeting is: {service.banner[:200]}. By version number it is affected by: {text}." + (" This is a package of a Linux distribution. Those often contain the fix without a new number, so check the installed package." if packaged else ""),
                impact="Attack programs for old server versions are public.", remediation=f"Update {product['name']} to the newest supported version.", cwe="CWE-1395", evidence=[{"notes": f"greeting on port {service.port}: {service.banner[:300]}"}], tags=["network", "component", *[h[2].lower() for h in hits]],
            ))
        return out

    @staticmethod
    def _protocol(ctx: ScanContext, host: str, service: Service) -> list[Finding]:
        """Old dialects that famous worms needed."""
        found: list[tuple[str, str, str, str, str, str, list[str]]] = []
        timeout = min(ctx.guard.policy.timeout, 3.0)
        if service.kind == "smb" and service.port == 445 or ctx.deep and service.kind == "unknown":
            ctx.guard.acquire()
            ctx.guard.acquire()
            old, compression = smb_dialects(host, service.port, timeout)
            if old:
                found.append(("smb1", "high", "confirmed", "SMB version 1 is on (EternalBlue, WannaCry, NotPetya and SambaCry used it)", "The server agreed to speak SMB 1. Whether the 2017 patch (MS17-010) is installed cannot be seen from outside.",
                              "Turn off SMB 1, install MS17-010 and close port 445 towards other networks.", ["eternalblue", "cve-2017-0144"]))
            if compression:
                found.append(("smb3-compression", "medium", "heuristic", "SMB 3.1.1 compression is on: check for the SMBGhost patch", "The server offers compression, the function with the SMBGhost hole (CVE-2020-0796). Patched servers offer it too.", "Install the March 2020 update (KB4551762) or newer on Windows 10 and Server 1903/1909.", ["smbghost", "cve-2020-0796"]))
        if service.kind == "rdp" or ctx.deep and service.kind == "unknown":
            ctx.guard.acquire()
            if rdp_without_nla(host, service.port, timeout):
                found.append(("rdp-nla", "medium", "confirmed", "Remote desktop talks to anyone before login (NLA is off)", "Network level authentication is not required. On old Windows versions without the 2019 patch this is what BlueKeep (CVE-2019-0708) needs.", "Require network level authentication, install all updates, and allow remote desktop only through a VPN.", ["bluekeep", "cve-2019-0708"]))
        return [
            Finding(title=f"{title} on port {service.port}", bug_class="exposure.old_protocol", severity=severity, url=f"tcp://{host}:{service.port}", method="TCP", parameter=key, confidence=confidence, description=text,
                    impact="Worms spread through these services without any login.", remediation=fix, cwe="CWE-1395" if confidence == "heuristic" else "CWE-477", evidence=[{"notes": text}], tags=["network", *tags])
            for key, severity, confidence, title, text, fix, tags in found
        ]

    def _identify(self, ctx: ScanContext, host: str, port: int) -> Service | None:
        guard = ctx.guard
        guard.check_port(host, port)
        timeout = min(guard.policy.timeout, 3.0)
        guard.acquire()
        greeting = _talk(host, port, b"", timeout, first_wait=0.6)
        if greeting is None:
            return None
        text = greeting.decode("latin-1")
        kind = next((k for k, pattern in _BANNERS if re.search(pattern, text, re.S | re.I)), "")
        if kind:
            service = Service(port, kind, _printable(text))
            if kind == "ftp" and ctx.active:
                guard.acquire()
                if self._anonymous_ftp(host, port, timeout):
                    service.open_access = "login as 'anonymous' was accepted"
            return service
        hint = _PORT_HINTS.get(port)
        for name, payload, yes, denied in sorted(_PROBES, key=lambda p: p[0] != hint):
            if name != hint and not ctx.deep:
                continue
            guard.acquire()
            if name == "mongodb":
                known, unlocked = _mongo_probe(host, port, timeout)
                if known:
                    return Service(port, name, "MongoDB", "listDatabases answered without login" if unlocked else "")
                continue
            answer = (_talk(host, port, payload, timeout) or b"").decode("latin-1")
            if re.search(yes, answer, re.S):
                return Service(port, name, _printable(answer), f"answered {_printable(payload.decode('latin-1'))!r} without login")
            if re.search(denied, answer, re.S):
                return Service(port, name, _printable(answer))
        guard.acquire()
        tls = _tls_web(host, port, timeout)
        if tls:
            return Service(port, "https" if port not in (636, 465, 993, 995) else "tls")
        guard.acquire()
        answer = (_talk(host, port, f"HEAD / HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: {ctx.client.user_agent}\r\nConnection: close\r\n\r\n".encode(), timeout) or b"").decode("latin-1")
        if answer.startswith("HTTP/"):
            return Service(port, "http", _printable(answer.split("\r\n\r\n")[0]))
        return Service(port, _BY_PORT.get(port, "unknown"), _printable(answer))

    @staticmethod
    def _anonymous_ftp(host: str, port: int, timeout: float) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.recv(1024)
                sock.sendall(b"USER anonymous\r\n")
                if not sock.recv(1024).startswith((b"331", b"230")):
                    return False
                sock.sendall(b"PASS anonymous@example.com\r\n")
                return sock.recv(1024).startswith(b"230")
        except OSError:
            return False

    def _finding(self, host: str, service: Service, public: bool) -> Finding | None:
        if service.kind not in _RISK or (not public and not service.open_access):
            return None  # inside a private network a reachable database is normal
        open_severity, reachable_severity, words = _RISK[service.kind]
        severity = open_severity if service.open_access else reachable_severity
        return Finding(
            title=f"{words} on port {service.port} " + ("works without login" if service.open_access else "is reachable from the internet"),
            bug_class="exposure.unauthenticated_service" if service.open_access else self.bug_class,
            severity=severity,
            url=f"tcp://{host}:{service.port}",
            method="TCP",
            parameter=service.kind,
            confidence="confirmed" if service.open_access or service.banner else "likely",
            description=f"Port {service.port} runs {words}." + (f" Proof: {service.open_access}." if service.open_access else "") + (f" Greeting: {service.banner[:200]}" if service.banner else ""),
            impact="Internal services give direct access to data or to the server itself when they are reachable by strangers.",
            remediation="Close the port at the firewall, bind the service to an internal address, and turn on authentication and encryption.",
            cwe="CWE-306" if service.open_access else "CWE-668",
            evidence=[{"notes": f"{service.kind} on {host}:{service.port}: {service.banner[:300]} {service.open_access}"}],
            tags=["network", service.kind],
        )


def _printable(text: str) -> str:
    return re.sub(r"[^\x20-\x7e]+", " ", text).strip()[:400]


# --- TLS ------------------------------------------------------------------------------------

_VERSIONS = {"SSL 3.0": 0x0300, "TLS 1.0": 0x0301, "TLS 1.1": 0x0302}
_ALL_CIPHERS = [0xC014, 0xC00A, 0x0039, 0x0035, 0xC013, 0xC009, 0x0033, 0x002F, 0xC012, 0xC008, 0x0016, 0x000A, 0x0005, 0x0004, 0xC011]
_WEAK = {
    "RC4 (Bar Mitzvah)": [0x0005, 0x0004, 0xC011, 0xC007], "3DES (SWEET32)": [0x000A, 0x0016, 0xC012, 0xC008], "NULL (no encryption)": [0x0001, 0x0002, 0x003B, 0xC010, 0xC006],
    "EXPORT (FREAK, broken on purpose)": [0x0003, 0x0006, 0x0008, 0x0014, 0x0062], "anonymous (no certificate)": [0x0018, 0x0034, 0x003A, 0x00A6, 0x00A7, 0xC018],
}
# Names under which these problems became known, so a report can be searched for them.
_NAMED = {"SSL 3.0": ("poodle", "cve-2014-3566"), "TLS 1.0": ("beast", "cve-2011-3389"), "RC4": ("bar-mitzvah", "cve-2015-2808"), "3DES": ("sweet32", "cve-2016-2183"), "EXPORT": ("freak", "cve-2015-0204")}


def client_hello(host: str, version: int, ciphers: list[int], *, compression: bytes = b"\0", extra: bytes = b"") -> bytes:
    """The first message of a handshake. ``extra`` holds more extensions, ready encoded."""
    name = host.encode("idna")
    extensions = extra
    if not re.fullmatch(r"[\d.]+|.*:.*", host):
        extensions += struct.pack(">HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    extensions += struct.pack(">HHHHHHH", 10, 10, 8, 23, 24, 25, 29) + struct.pack(">HHBB", 11, 2, 1, 0)
    if version >= 0x0303:
        algorithms = [0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0201, 0x0203, 0x0804, 0x0805, 0x0806]
        extensions += struct.pack(">HHH", 13, 2 + 2 * len(algorithms), 2 * len(algorithms)) + b"".join(struct.pack(">H", a) for a in algorithms)
    body = struct.pack(">H", version) + struct.pack(">I", int(time.time())) + secrets.token_bytes(28) + b"\0"
    body += struct.pack(">H", 2 * len(ciphers)) + b"".join(struct.pack(">H", c) for c in ciphers) + bytes([len(compression)]) + compression
    if version > 0x0300:
        body += struct.pack(">H", len(extensions)) + extensions
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16" + struct.pack(">HH", min(version, 0x0301), len(handshake)) + handshake


def server_choice(data: bytes) -> tuple[int, int] | None:
    """(version, cipher) from a ServerHello, None when the handshake was refused."""
    if len(data) < 44 or data[0] != 0x16 or data[5] != 2:
        return None
    version = struct.unpack(">H", data[9:11])[0]
    offset = 44 + data[43]
    return (version, struct.unpack(">H", data[offset : offset + 2])[0]) if len(data) >= offset + 2 else None


@register
class TlsCheck(Check):
    name = "tls"
    bug_class = "crypto.tls"
    risk = "safe"
    order = 28
    description = "TLS: certificate problems and expiry, old protocol versions (SSL 3.0, TLS 1.0, TLS 1.1), weak ciphers, and HTTP without redirect to HTTPS"

    def run(self, ctx: ScanContext) -> list[Finding]:
        if ctx.guard.policy.proxy:
            return []
        host = urlsplit(ctx.base_url).hostname or ""
        endpoints = []
        for origin in [ctx.client.origin(ctx.base_url), *ctx.extra.get("web_services", [])]:
            split = urlsplit(origin)
            if split.scheme == "https":
                endpoints.append(split.port or 443)
        findings = [f for port in dict.fromkeys(endpoints) for f in self._port(ctx, host, port)]
        return findings + self._plain_http(ctx, host)

    def _port(self, ctx: ScanContext, host: str, port: int) -> list[Finding]:
        ctx.guard.check_port(host, port)
        url = f"https://{host}:{port}/" if port != 443 else f"https://{host}/"
        findings = self._certificate(ctx, host, port, url)

        def offered(version: int, ciphers: list[int]) -> tuple[int, int] | None:
            ctx.guard.acquire()
            data = _talk(host, port, client_hello(host, version, ciphers), 5.0)
            choice = server_choice(data or b"")
            return choice if choice and choice[0] == version and choice[1] in ciphers else None

        old = [name for name, version in _VERSIONS.items() if offered(version, _ALL_CIPHERS)]
        named = [tag for name in old for tag in _NAMED.get(name, ())]
        if old:
            findings.append(self._finding(url, "old-protocol", f"Old TLS versions accepted: {', '.join(old)}", "high" if "SSL 3.0" in old else "medium", f"The server accepts {', '.join(old)}. These versions have known weaknesses (POODLE, BEAST) and are forbidden by PCI DSS and NIST SP 800-52r2.", "Allow only TLS 1.2 and TLS 1.3.", "CWE-326", named))
        weak = [name for name, ciphers in _WEAK.items() if offered(0x0303, ciphers) or (old and offered(_VERSIONS[old[-1]], ciphers))]
        if weak:
            serious = any(not w.startswith(("3DES", "RC4")) for w in weak)
            findings.append(self._finding(url, "weak-cipher", f"Weak encryption accepted: {', '.join(weak)}", "high" if serious else "medium", f"The server agrees to use: {', '.join(weak)}.", "Allow only AES-GCM and ChaCha20 ciphers with forward secrecy.", "CWE-327", [tag for name in weak for tag in _NAMED.get(name.split(" ")[0], ())]))
        return findings

    def _certificate(self, ctx: ScanContext, host: str, port: int, url: str) -> list[Finding]:
        ctx.guard.acquire()
        context = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=8) as raw, context.wrap_socket(raw, server_hostname=host) as tls:
                certificate = tls.getpeercert() or {}
        except ssl.SSLCertVerificationError as exc:
            kinds = (("expired", "The certificate has expired"), ("self-signed", "The certificate is self-signed"), ("self signed", "The certificate is self-signed"), ("Hostname mismatch", "The certificate is for another name"), ("IP address mismatch", "The certificate is for another address"), ("too weak", "The certificate uses a weak key or signature"), ("unable to get local issuer", "The certificate chain is incomplete or not trusted"))
            title = next((t for word, t in kinds if word in exc.verify_message), "The certificate is not valid")
            return [self._finding(url, "certificate", title, "medium" if is_public(host) else "low", f"Checking the certificate failed: {exc.verify_message}. Visitors see a warning, or get used to ignoring it.", "Install a valid certificate from a trusted authority and renew it automatically.", "CWE-295")]
        except (OSError, ssl.SSLError):
            return []
        days = int((ssl.cert_time_to_seconds(certificate["notAfter"]) - time.time()) / 86400) if certificate.get("notAfter") else 999
        if days < 21:
            return [self._finding(url, "certificate-expiry", f"The certificate expires in {days} days", "low", f"Valid until {certificate['notAfter']}.", "Renew the certificate and automate renewal.", "CWE-298")]
        return []

    def _plain_http(self, ctx: ScanContext, host: str) -> list[Finding]:
        resp: Response | None = None
        if ctx.base_url.startswith("http://") and is_public(host):
            resp = ctx.client.get(ctx.base_url)
        if resp is None or resp.status == 0 or resp.header("location").startswith("https://"):
            return []
        login = any(re.search(r"type=[\"']?password", r.body, re.I) for r in ctx.discovery.responses)
        return [self._finding(resp.url, "plain-http", "Login page is served without encryption" if login else "Site is served without encryption", "high" if login else "medium", "The site answers over plain HTTP and does not send visitors to HTTPS.", "Redirect every request to HTTPS and send the Strict-Transport-Security header.", "CWE-319")]

    def _finding(self, url: str, key: str, title: str, severity: str, text: str, fix: str, cwe: str, names: Iterable[str] = ()) -> Finding:
        return Finding(
            title=title, bug_class=f"{self.bug_class}.{key.replace('-', '_')}", severity=severity, url=url, parameter=key, confidence="confirmed", description=text,
            impact="Somebody on the network path may read or change the traffic.", remediation=fix, cwe=cwe, evidence=[{"notes": text}], tags=["tls", "crypto", *names],
        )

