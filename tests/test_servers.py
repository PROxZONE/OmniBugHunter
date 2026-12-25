"""Web server, app server, network service, TLS and DNS checks against small local stand-ins."""

import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from ombh import dnsclient
from ombh.scanner import domain, infra
from ombh.scanner.engine import run_scan
from ombh.scanner.versions import in_range
from ombh.scope import ScopePolicy, ScopeViolation


def web(headers, body="<html><title>Home</title>hello</html>", tls=None):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response_only(200 if self.path.split("?")[0] == "/" else 404)
            data = body.encode() if self.path.split("?")[0] == "/" else b"nothing"
            for name, value in {"Content-Type": "text/html", "Content-Length": str(len(data)), **headers}.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_HEAD = do_POST = do_OPTIONS = do_GET

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.handle_error = lambda *args: None
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def service(answer, greeting=b""):
    """A TCP service: sends ``greeting``, then ``answer(data)`` for each question."""
    listener = socket.create_server(("127.0.0.1", 0))

    def talk(conn):
        with conn:
            conn.settimeout(3)
            try:
                if greeting:
                    conn.sendall(greeting)
                while data := conn.recv(4096):
                    reply = answer(data)
                    if reply is None:
                        return
                    conn.sendall(reply)
            except OSError:
                pass

    def loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=talk, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return listener, listener.getsockname()[1]


def scan(base, checks, ports=(), **options):
    policy = ScopePolicy(engagement="s", targets=[base], authorized=True, authorization_note="own test server", allow_local=True, max_rps=0, max_requests=5000, ports=list(ports))
    return run_scan(policy, check_names=checks, **options)


class ServerSoftwareTests(unittest.TestCase):
    def scan_banner(self, headers):
        server, port = web(headers)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return scan(f"http://127.0.0.1:{port}", ["server_software"]).findings

    def test_vulnerable_apache(self):
        findings = self.scan_banner({"Server": "Apache/2.4.49 (Unix)"})
        hit = next(f for f in findings if "CVE-2021-41773" in f.description + " ".join(f.tags))
        self.assertEqual(hit.severity, "critical")
        self.assertEqual(hit.confidence, "likely")  # a banner alone is not proof

    def test_ended_support(self):
        findings = self.scan_banner({"Server": "nginx", "X-Powered-By": "PHP/5.6.40"})
        self.assertTrue(any("support" in f.title.lower() and "PHP" in f.title for f in findings))

    def test_no_version_no_claim(self):
        self.assertFalse([f for f in self.scan_banner({"Server": "nginx"}) if f.severity in ("high", "critical")])

    def test_version_ranges(self):
        self.assertTrue(in_range("2.4.49", "2.4.49", "2.4.50"))
        self.assertFalse(in_range("2.4.50", "2.4.49", "2.4.50"))
        self.assertFalse(in_range("2.4.9", "2.4.49", "2.4.50"))
        self.assertTrue(in_range("9.0.9", None, "9.0.31"))


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.server, port = web({"Server": "nginx"})
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{port}"

    def open(self, answer, greeting=b""):
        listener, port = service(answer, greeting)
        self.addCleanup(listener.close)
        return port

    def test_open_services_are_reported_and_locked_ones_are_not(self):
        redis_open = self.open(lambda d: b"+PONG\r\n" if b"PING" in d else b"-ERR unknown\r\n")
        redis_locked = self.open(lambda d: b"-NOAUTH Authentication required.\r\n" if d.startswith(b"*1") else None)
        debugger = self.open(lambda d: b"JDWP-Handshake" if d == b"JDWP-Handshake" else None)
        ssh = self.open(lambda d: None, b"SSH-2.0-OpenSSH_9.9\r\n")
        result = scan(self.base, ["services"], [redis_open, redis_locked, debugger, ssh], active=True, depth="deep")
        self.assertEqual(result.stats.errors, [])
        found = {f.url.rsplit(":", 1)[1]: f for f in result.findings if f.url.startswith("tcp://")}
        self.assertEqual(set(found), {str(redis_open), str(debugger)})
        self.assertTrue(all(f.severity == "critical" and f.confidence == "confirmed" for f in found.values()))

    def test_ftp_with_anonymous_login(self):
        port = self.open(lambda d: b"331 send password\r\n" if d.startswith(b"USER") else b"230 welcome\r\n", b"220 vsFTPd ready\r\n")
        findings = scan(self.base, ["services"], [port], active=True).findings
        self.assertEqual([f.parameter for f in findings], ["ftp"])

    def test_console_on_another_port_is_tested(self):
        admin, port = web({"Server": "Jetty(10.0.13)", "X-Jenkins": "2.401"}, "<html><title>Dashboard [Jenkins]</title></html>")
        self.addCleanup(admin.server_close)
        self.addCleanup(admin.shutdown)
        findings = scan(self.base, ["services", "signatures", "server_software"], [port], active=True).findings
        self.assertTrue(any(f":{port}" in f.url for f in findings), [f.title for f in findings])

    def test_versions_in_greetings(self):
        old = self.open(lambda d: None, b"SSH-2.0-OpenSSH_9.6p1\r\n")
        packaged = self.open(lambda d: None, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n")
        fixed = self.open(lambda d: None, b"SSH-2.0-OpenSSH_9.8p1\r\n")
        found = {f.url.rsplit(":", 1)[1]: f for f in scan(self.base, ["services"], [old, packaged, fixed], active=True).findings}
        self.assertEqual(set(found), {str(old), str(packaged)})
        self.assertIn("cve-2024-6387", found[str(old)].tags)
        self.assertEqual((found[str(old)].severity, found[str(old)].confidence), ("high", "likely"))
        self.assertEqual((found[str(packaged)].severity, found[str(packaged)].confidence), ("medium", "heuristic"))

    def test_old_windows_protocols(self):
        def smb(old, compression):
            def answer(data):
                if data[4:8] == b"\xffSMB":
                    return b"\0\0\0\x29\xffSMB\x72" + bytes(27) + b"\x11\0\0" + bytes(10) if old else None
                if data[4:8] == b"\xfeSMB":
                    context = struct.pack("<HHI", 3, 10, 0) + struct.pack("<HHIH", 1, 0, 0, 1)
                    body = struct.pack("<HHHH", 65, 1, 0x0311, 1 if compression else 0) + bytes(48) + struct.pack("<HHI", 128, 0, 128)
                    return b"\0\0\0\xff\xfeSMB" + bytes(60) + body + (context if compression else b"")
                return None
            return answer

        def rdp(reply):
            return lambda data: bytes.fromhex(reply) if data.startswith(b"\x03\0\0\x13\x0e\xe0") else None

        cases = {
            self.open(smb(True, False)): {"smb1"}, self.open(smb(False, True)): {"smb3-compression"}, self.open(smb(False, False)): set(),
            self.open(rdp("030000130ed000001234000209080001000000")): {"rdp-nla"}, self.open(rdp("030000130ed000001234000300080005000000")): set(),
        }
        findings = scan(self.base, ["services"], list(cases), active=True, depth="deep").findings
        for port, expected in cases.items():
            self.assertEqual({f.parameter for f in findings if f.url.endswith(f":{port}")}, expected)

    def test_old_exchange_build(self):
        builds = {"15.2.595.3": True, "15.2.792.15": False, "15.1.2242.4": True, "15.1.2242.12": False}
        for build, vulnerable in builds.items():
            with self.subTest(build):
                server, port = web({"X-OWA-Version": build})
                self.addCleanup(server.server_close)
                self.addCleanup(server.shutdown)
                findings = scan(f"http://127.0.0.1:{port}", ["server_software"]).findings
                self.assertEqual(any("ProxyShell" in f.description for f in findings), vulnerable)

    def test_only_listed_ports_are_touched(self):
        asked = []
        port = self.open(lambda d: asked.append(d))
        result = scan(self.base, ["services"], active=True)
        self.assertEqual((result.findings, asked), ([], []))
        self.assertNotIn(port, ScopePolicy(engagement="s", targets=[self.base]).port_list())

    def test_guard_refuses_other_ports(self):
        from ombh.scope import ScopeGuard

        guard = ScopeGuard(ScopePolicy(engagement="s", targets=[self.base], authorized=True, authorization_note="x", allow_local=True, ports=[6379]))
        guard.check_port("127.0.0.1", 6379)
        for host, port in (("127.0.0.1", 22), ("127.0.0.2", 6379), ("example.com", 6379)):
            with self.subTest(host=host, port=port), self.assertRaises(ScopeViolation):
                guard.check_port(host, port)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl program")
class TlsTests(unittest.TestCase):
    def serve(self, days, minimum=ssl.TLSVersion.TLSv1_2):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", folder / "k", "-out", folder / "c", "-days", str(days), "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(folder / "c", folder / "k")
        context.minimum_version = minimum
        server, port = web({"Server": "nginx"}, tls=context)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return port, folder / "c"

    def test_self_signed_certificate(self):
        port, _ = self.serve(90)
        policy = ScopePolicy(engagement="s", targets=[f"https://127.0.0.1:{port}"], authorized=True, authorization_note="x", allow_local=True, max_rps=0, verify_tls=False)
        findings = run_scan(policy, check_names=["tls"]).findings
        self.assertEqual([f.title for f in findings], ["The certificate is self-signed"])

    def test_trusted_certificate_close_to_its_end(self):
        port, certificate = self.serve(5)
        with mock.patch.dict("os.environ", {"SSL_CERT_FILE": str(certificate)}):
            findings = scan(f"https://127.0.0.1:{port}", ["tls"]).findings
        self.assertTrue(any("expires in" in f.title for f in findings), [f.title for f in findings])

    def test_old_protocol_answers_are_understood(self):
        hello = infra.client_hello("example.com", 0x0301, [0x002F])
        self.assertEqual((hello[0], hello[5]), (22, 1))
        body = b"\x03\x01" + b"R" * 32 + b"\x00" + b"\x00\x2f" + b"\x00"
        answer = b"\x16\x03\x01" + (len(body) + 4).to_bytes(2, "big") + b"\x02" + len(body).to_bytes(3, "big") + body
        self.assertEqual(infra.server_choice(answer), (0x0301, 0x002F))
        self.assertIsNone(infra.server_choice(b"\x15\x03\x01\x00\x02\x02\x46"))
        self.assertIsNone(infra.server_choice(b""))


class DomainTests(unittest.TestCase):
    def test_organisation_domain(self):
        for host, wanted in (("www.example.com", "example.com"), ("a.b.example.gov.uk", "example.gov.uk"), ("x.nic.in", "x.nic.in"), ("example.gov", "example.gov")):
            self.assertEqual(domain.organisation_domain(host), wanted)

    def mail(self, records):
        check = domain.DomainCheck()
        check.ask = lambda name, kind: dnsclient.Answer(0, [(name, kind, v) for v in records.get((name, kind), [])])
        return {f.parameter: f.severity for f in check._mail("example.org")}

    def test_mail_records(self):
        good = {("example.org", "TXT"): ["v=spf1 mx -all"], ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject"]}
        self.assertEqual(self.mail(good), {})
        self.assertEqual(self.mail({}), {"spf": "medium", "dmarc": "medium"})
        self.assertEqual(self.mail({**good, ("example.org", "TXT"): ["v=spf1 +all"]}), {"spf": "high"})
        self.assertEqual(self.mail({**good, ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=none"]}), {"dmarc": "low"})

    def test_dangling_name(self):
        class Ctx:
            class discovery:
                responses = []

        check = domain.TakeoverCheck()
        answers = {("old.example.org", "A"): (0, [("old.example.org", "CNAME", "gone-app.azurewebsites.net")])}
        check.ask = lambda name, kind: dnsclient.Answer(*answers.get((name, kind), (dnsclient.NXDOMAIN, [])))
        self.assertIn("taken over", check._probe(Ctx, "old.example.org", "www.example.org").title)
        answers[("gone-app.azurewebsites.net", "A")] = (0, [("gone-app.azurewebsites.net", "A", "192.0.2.1")])
        self.assertIsNone(check._probe(Ctx, "old.example.org", "www.example.org"))

    def test_dns_answer_is_parsed(self):
        question = dnsclient.build_query("example.org", "TXT", 7)
        text = b"v=spf1 -all"
        reply = question[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question[12:12 + 17] + b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c" + (len(text) + 1).to_bytes(2, "big") + bytes([len(text)]) + text
        self.assertEqual(dnsclient.parse_answer(reply).values("TXT"), ["v=spf1 -all"])

    def test_ip_addresses_have_no_mail_domain(self):
        server, port = web({"Server": "nginx"})
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with mock.patch.object(domain.DomainCheck, "_mail", side_effect=AssertionError("asked DNS for an address")):
            self.assertEqual(scan(f"http://127.0.0.1:{port}", ["domain"], active=True).findings, [])


if __name__ == "__main__":
    unittest.main()
