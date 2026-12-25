"""UNION-based and out-of-band SQL injection, plus a page that only reflects input (must stay quiet)."""

import re
import struct
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from ombh.scanner.engine import run_scan
from ombh.scope import ScopePolicy


def _split_columns(text: str) -> list[str]:
    parts, depth, current = [], 0, ""
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
    parts.append(current.strip())
    return [p for p in parts if p]


def _render(col: str) -> str:
    col = col.strip()
    if col.upper() == "NULL":
        return ""
    if re.fullmatch(r"@@version|version\(\)|sqlite_version\(\)", col, re.I):
        return "8.0.33-MockDB"
    if len(col) >= 2 and col[0] == "'" and col[-1] == "'":
        return col[1:-1]
    return col


class UnionSite(BaseHTTPRequestHandler):
    """A reflected search page backed by a 3-column query: SELECT name,price,sku FROM items WHERE cat='<q>'."""

    def log_message(self, *a):
        return

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True).get("q", [""])[0]
        status, rows = 200, ["<tr><td>Widget</td><td>9</td><td>W1</td></tr>"]
        union = re.search(r"union\s+select\s+(.*?)(?:--|#|$)", q, re.I | re.S)
        if union:
            cols = _split_columns(union.group(1))
            if len(cols) != 3:
                # A wrong column count is the one error this blind endpoint reveals; a lone quote is swallowed,
                # so error-based and boolean detection stay quiet and UNION is what gets exercised here.
                status, rows = 500, ["the used SELECT statements have a different number of columns"]
            else:
                rows.append("<tr>" + "".join(f"<td>{_render(c)}</td>" for c in cols) + "</tr>")
        body = f"<h1>Results for: {q}</h1><table>{''.join(rows)}</table>".encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EchoSite(BaseHTTPRequestHandler):
    """Reflects the input but runs no query at all. UNION detection must not fire here."""

    def log_message(self, *a):
        return

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True).get("q", [""])[0]
        body = f"<p>You searched for: {q}</p>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class StrippingSite(EchoSite):
    """Removes special characters and repeats the rest, so the marker shows up without any database."""

    strip = r"[^\w ]"

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True).get("q", [""])[0]
        body = f"<p>You searched for: {re.sub(self.strip, '', q)}</p>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FilteredSite(EchoSite):
    """A request filter refuses UNION. Its page must not pass for an accepted query."""

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True).get("q", [""])[0]
        refused = "union" in q.lower()
        body = f"<p>Request refused, your text: {q.replace(chr(39), '')}</p>".encode() if refused else f"<p>widget {len(q)}</p>".encode()
        self.send_response(403 if refused else 200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server:
    def __init__(self, handler):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _scan(base, **oob):
    policy = ScopePolicy.from_dict({
        "engagement": "sqli", "authorized": True, "authorization_note": "own test",
        "targets": [base], "allow_local": True, "max_rps": 0, "max_requests": 40000,
        **({"oob": oob} if oob else {}),
    })
    return run_scan(policy, recipe={"endpoints": [{"url": "/search", "params": {"q": "widget"}}]}, active=True, check_names=["sqli"], depth="normal")


class SqliTests(unittest.TestCase):
    def test_union_based_is_found_with_version(self):
        srv = Server(UnionSite)
        self.addCleanup(srv.close)
        result = _scan(srv.base)
        union = [f for f in result.findings if "union-based" in f.tags]
        self.assertEqual(len(union), 1, [f.title for f in result.findings])
        self.assertEqual(result.stats.errors, [])
        self.assertIn("8.0.33-MockDB", union[0].description + str(union[0].evidence))

    def test_plain_reflection_is_not_union(self):
        srv = Server(EchoSite)
        self.addCleanup(srv.close)
        result = _scan(srv.base)
        self.assertEqual([f.title for f in result.findings if "union-based" in f.tags], [])

    def test_changed_reflection_and_block_pages_are_not_union(self):
        for site in (StrippingSite, FilteredSite):
            with self.subTest(site=site.__name__):
                srv = Server(site)
                self.addCleanup(srv.close)
                self.assertEqual([f.title for f in _scan(srv.base).findings], [])


class OobSite(BaseHTTPRequestHandler):
    """A blind endpoint: when a payload names a host, it fires a DNS query at that host, like a database would."""

    def log_message(self, *a):
        return

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True).get("q", [""])[0]
        host = re.search(r"([0-9a-f]{6,}\.[\w.-]+?)\\", q) or re.search(r"GET_HOST_ADDRESS\('([^']+)'", q)
        if host:
            self._lookup(host.group(1))
        body = b"<p>searching...</p>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _lookup(self, name: str):
        import socket

        parts = name.split(".")
        qname = b"".join(bytes([len(p)]) + p.encode() for p in parts) + b"\x00"
        packet = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(packet, ("127.0.0.1", self.server.dns_port))  # type: ignore[attr-defined]
        finally:
            sock.close()


class OobTests(unittest.TestCase):
    def test_out_of_band_sqli_callback(self):
        import socket

        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        dns_port = probe.getsockname()[1]
        probe.close()
        srv = Server(OobSite)
        srv.server.dns_port = dns_port  # type: ignore[attr-defined]
        self.addCleanup(srv.close)
        result = _scan(srv.base, host="127.0.0.1", bind="127.0.0.1", dns_port=dns_port, public_ip="127.0.0.1")
        oob = [f for f in result.findings if "out-of-band" in f.tags]
        self.assertTrue(oob, [f.title for f in result.findings])


if __name__ == "__main__":
    unittest.main()
