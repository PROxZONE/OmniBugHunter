import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from ombh.http import HttpClient
from ombh.scanner.advanced import HppCheck, LdapInjectionCheck
from ombh.scanner.base import DiscoveredEndpoint, DiscoveryResult, ScanContext, all_check_names
from ombh.scope import ScopeGuard, ScopePolicy


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def _send(self, status, body, content_type="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/ldap":
            user = (qs.get("user") or [""])[0]
            if any(ch in user for ch in "()*\\"):
                self._send(500, "LDAP error: invalid DN syntax in search filter", "text/plain")
            else:
                self._send(401, '{"error": "invalid credentials"}', "application/json")
            return
        if parsed.path == "/echo":
            value = (qs.get("q") or [""])[-1]
            self._send(200, f"<html><body>Echo: {value}</body></html>")
            return
        if parsed.path == "/first":
            value = (qs.get("q") or [""])[0]
            self._send(200, f"<html><body>Echo: {value}</body></html>")
            return
        self._send(200, "<html><body>ok</body></html>")


class AdvancedCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def make_ctx(self, discovery=None):
        policy = ScopePolicy(
            engagement="test",
            targets=[self.base],
            authorized=True,
            authorization_note="unit test fixture",
            max_rps=0,
            max_requests=500,
            allow_local=True,
        )
        guard = ScopeGuard(policy, active=True)
        client = HttpClient(guard, retries=0)
        return ScanContext(
            base_url=self.base,
            client=client,
            guard=guard,
            recipe={},
            discovery=discovery or DiscoveryResult(),
            active=True,
        )

    def test_checks_are_registered(self):
        names = all_check_names()
        self.assertIn("ldap", names)
        self.assertIn("hpp", names)

    def test_ldap_injection_detected(self):
        discovery = DiscoveryResult(endpoints=[DiscoveredEndpoint("GET", f"{self.base}/ldap", params=["user"])])
        findings = LdapInjectionCheck().run(self.make_ctx(discovery=discovery))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].bug_class, "injection.ldap")
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].parameter, "user")

    def test_ldap_injection_quiet_when_clean(self):
        discovery = DiscoveryResult(endpoints=[DiscoveredEndpoint("GET", f"{self.base}/first", params=["q"])])
        self.assertEqual(LdapInjectionCheck().run(self.make_ctx(discovery=discovery)), [])

    def test_hpp_last_value_wins_detected(self):
        discovery = DiscoveryResult(endpoints=[DiscoveredEndpoint("GET", f"{self.base}/echo", params=["q"])])
        findings = HppCheck().run(self.make_ctx(discovery=discovery))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].bug_class, "injection.http_parameter_pollution")
        self.assertEqual(findings[0].severity, "low")
        self.assertEqual(findings[0].parameter, "q")

    def test_hpp_first_value_wins_is_quiet(self):
        discovery = DiscoveryResult(
            endpoints=[
                DiscoveredEndpoint("GET", f"{self.base}/first", params=["q"]),
                DiscoveredEndpoint("GET", f"{self.base}/clean", params=["q"]),
            ]
        )
        self.assertEqual(HppCheck().run(self.make_ctx(discovery=discovery)), [])


if __name__ == "__main__":
    unittest.main()
