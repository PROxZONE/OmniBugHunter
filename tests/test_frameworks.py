import json
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ombh import resources as resources_lib
from ombh.evals import build_lab_policy, build_lab_recipe
from ombh.http import HttpClient
from ombh.lab.app import make_server
from ombh.scanner.base import DiscoveredEndpoint, DiscoveryResult, ScanContext, all_check_names
from ombh.scanner.frameworks import (
    FrameworkDebugCheck,
    SourceDisclosureCheck,
    TypeJugglingCheck,
    ViewStateCheck,
)
from ombh.scope import ScopeGuard, ScopePolicy

ROOT = Path(__file__).resolve().parents[1]
CART_PAGE = (
    "<html><body><form action='/legacy/cart.aspx' method='post'>"
    "<input type='hidden' name='__VIEWSTATE' value='Y2FydC12aWV3c3RhdGUtdmFsdWUtZml4dHVyZQ=='>"
    "<input type='hidden' name='__VIEWSTATEGENERATOR' value='CA0B0334'></form></body></html>"
)
SECURE_PAGE = (
    "<html><body><form action='/legacy/secure.aspx' method='post'>"
    "<input type='hidden' name='__VIEWSTATE' value='c2VjdXJlLXZpZXdzdGF0ZS12YWx1ZS1maXh0dXJl'></form></body></html>"
)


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
        path = urlparse(self.path).path
        if path == "/debug/pprof/":
            self._send(200, "<html><title>/debug/pprof/</title>Types of profiles available: goroutine</html>")
        elif path == "/rails/info/routes":
            self._send(200, "<html><table><th>HTTP Verb</th><th>Controller#Action</th></table></html>")
        elif path == "/actuator":
            self._send(200, "<html>actuator disabled</html>")
        elif path == "/legacy/checkout.php":
            self._send(200, "<html><body>Rendered checkout page</body></html>")
        elif path == "/legacy/checkout.php~":
            self._send(200, "<?php\n$db = new PDO('sqlite:shop.db');\n?>", "text/plain")
        elif path == "/legacy/orders.asp":
            self._send(200, "<html><body>Rendered orders page</body></html>")
        elif path == "/legacy/orders.asp::$DATA":
            self._send(200, '<%@ Language=VBScript %>\n<% Response.Write "orders" %>', "text/plain")
        elif path == "/legacy/clean.php":
            self._send(200, "<html><body>Clean page</body></html>")
        elif path == "/legacy/clean.php~":
            self._send(200, "<html><body>Still HTML, no source</body></html>")
        elif path == "/legacy/cart.aspx":
            self._send(200, CART_PAGE)
        elif path == "/legacy/secure.aspx":
            self._send(200, SECURE_PAGE)
        else:
            self._send(404, "not found")

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        if path == "/legacy/cart.aspx":
            self._send(200, "<html><body>Cart saved</body></html>")
        elif path == "/legacy/secure.aspx":
            form = parse_qs(raw, keep_blank_values=True)
            if form.get("__VIEWSTATE", [""])[0] != "c2VjdXJlLXZpZXdzdGF0ZS12YWx1ZS1maXh0dXJl":
                self._send(500, "Validation of viewstate MAC failed.")
            else:
                self._send(200, "<html><body>ok</body></html>")
        else:
            self._send(404, "not found")


class FrameworkCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def make_ctx(self, discovery=None, recipe=None):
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
            recipe=recipe or {},
            discovery=discovery or DiscoveryResult(),
            active=True,
        )

    def test_checks_are_registered(self):
        names = all_check_names()
        for expected in ("framework_debug", "source_disclosure", "viewstate", "type_juggling"):
            self.assertIn(expected, names)

    def test_framework_debug_detects_markers_only(self):
        findings = FrameworkDebugCheck().run(self.make_ctx())
        urls = sorted(f.url for f in findings)
        self.assertEqual(urls, [f"{self.base}/debug/pprof/", f"{self.base}/rails/info/routes"])
        self.assertTrue(all(f.bug_class == "exposure.framework_debug" for f in findings))
        by_url = {f.url: f for f in findings}
        self.assertEqual(by_url[f"{self.base}/debug/pprof/"].severity, "high")
        self.assertIn("go", by_url[f"{self.base}/debug/pprof/"].tags)
        self.assertIn("ruby on rails", by_url[f"{self.base}/rails/info/routes"].tags)

    def test_source_disclosure_detects_php_backup_and_asp_ads(self):
        discovery = DiscoveryResult(
            pages=[
                f"{self.base}/legacy/checkout.php",
                f"{self.base}/legacy/orders.asp",
                f"{self.base}/legacy/clean.php",
            ]
        )
        findings = SourceDisclosureCheck().run(self.make_ctx(discovery))
        urls = sorted(f.url for f in findings)
        self.assertEqual(urls, [f"{self.base}/legacy/checkout.php~", f"{self.base}/legacy/orders.asp::$DATA"])
        by_url = {f.url: f for f in findings}
        self.assertIn("PHP", by_url[f"{self.base}/legacy/checkout.php~"].title)
        self.assertIn("Classic ASP", by_url[f"{self.base}/legacy/orders.asp::$DATA"].title)
        self.assertTrue(all(f.bug_class == "exposure.source_disclosure" for f in findings))
        self.assertTrue(all(f.severity == "high" for f in findings))

    def test_viewstate_tampering_detected_but_mac_enforced_is_quiet(self):
        discovery = DiscoveryResult(pages=[f"{self.base}/legacy/cart.aspx", f"{self.base}/legacy/secure.aspx"])
        findings = ViewStateCheck().run(self.make_ctx(discovery))
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.bug_class, "misconfig.viewstate_mac")
        self.assertEqual(finding.url, f"{self.base}/legacy/cart.aspx")
        self.assertEqual(finding.parameter, "__VIEWSTATE")
        self.assertEqual(finding.confidence, "likely")


class TypeJugglingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server("127.0.0.1", 0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def make_ctx(self, discovery=None, recipe=None):
        policy = build_lab_policy(self.base)
        guard = ScopeGuard(policy, active=True)
        client = HttpClient(guard, retries=0)
        return ScanContext(
            base_url=self.base,
            client=client,
            guard=guard,
            recipe=recipe if recipe is not None else build_lab_recipe(),
            discovery=discovery or DiscoveryResult(),
            active=True,
        )

    def test_lab_php_login_is_vulnerable_to_array_and_magic_hash(self):
        ctx = self.make_ctx()
        wrong = ctx.client.post_form(f"{self.base}/api/php-login", {"username": "alice", "password": "wrong-password-ombh"})
        self.assertEqual(wrong.status, 401)
        array = ctx.client.post_form(f"{self.base}/api/php-login", {"username": "alice", "password[]": "x"})
        self.assertEqual(array.status, 200)
        magic = ctx.client.post_form(f"{self.base}/api/php-login", {"username": "alice", "password": "240610708"})
        self.assertEqual(magic.status, 200)

    def test_type_juggling_detected_on_discovered_form(self):
        ep = DiscoveredEndpoint(
            "POST",
            f"{self.base}/api/php-login",
            params=["username", "password", "csrf_token"],
            form_fields={"username": "alice", "password": "test", "csrf_token": "lab"},
            source="form",
        )
        findings = TypeJugglingCheck().run(self.make_ctx(DiscoveryResult(endpoints=[ep])))
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.bug_class, "auth.type_juggling")
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.parameter, "password")
        self.assertIn("password[]", finding.description)

    def test_type_juggling_detected_on_json_login(self):
        recipe = build_lab_recipe()
        recipe["login"] = {
            "url": "/api/php-login",
            "json": {"username": "alice", "password": "x"},
            "valid_username": "alice",
            "wrong_password": "wrong-password-ombh",
        }
        findings = TypeJugglingCheck().run(self.make_ctx(recipe=recipe))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].url, f"{self.base}/api/php-login")
        self.assertIn("JSON value", findings[0].description)

    def test_strict_lab_login_is_not_flagged(self):
        findings = TypeJugglingCheck().run(self.make_ctx())
        self.assertEqual(findings, [])


class ResourceCatalogTests(unittest.TestCase):
    def test_catalog_has_all_awesome_hacking_lists(self):
        self.assertEqual(len(resources_lib.RESOURCES), 79)
        self.assertEqual(len({r.name for r in resources_lib.RESOURCES}), 79)
        self.assertEqual(len({r.url for r in resources_lib.RESOURCES}), 79)

    def test_every_area_is_documented(self):
        for resource in resources_lib.RESOURCES:
            self.assertTrue(resource.areas, resource.name)
            for area in resource.areas:
                self.assertIn(area, resources_lib.AREA_GUIDE, f"{resource.name}: {area}")
        self.assertEqual(set(resources_lib.area_summary()), set(resources_lib.AREA_GUIDE))

    def test_search_and_filters(self):
        self.assertEqual(resources_lib.get_resource("Vulhub").url, "https://github.com/vulhub/vulhub")
        hits = resources_lib.search_resources(area="auth")
        names = {r.name for r in hits}
        self.assertIn("PayloadsAllTheThings", names)
        self.assertIn("API Security Checklist", names)
        self.assertIn("Web Hacking", names)
        self.assertEqual(resources_lib.search_resources("no-such-keyword-xyz"), [])
        self.assertIn("type_juggling", resources_lib.area_guide("auth"))
        self.assertEqual(resources_lib.to_catalog()["count"], 79)

    def test_cli_resources_json_and_guide(self):
        out = subprocess.run(
            [sys.executable, "-m", "ombh", "resources", "--json"],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        data = json.loads(out.stdout)
        self.assertEqual(data["count"], 79)
        self.assertEqual(data["source"], resources_lib.AWESOME_HACKING_URL)
        guide = subprocess.run(
            [sys.executable, "-m", "ombh", "resources", "--guide"],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(guide.returncode, 0, guide.stderr)
        self.assertIn("total: 79 lists", guide.stdout)
        bad = subprocess.run(
            [sys.executable, "-m", "ombh", "resources", "--area", "not-an-area"],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
