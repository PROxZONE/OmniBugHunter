import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from ombh.http import HttpClient, Response
from ombh.scanner.base import DiscoveredEndpoint, DiscoveryResult, ScanContext, all_check_names, get_checks
from ombh.scanner.headers import CookieFlagsCheck
from ombh.scanner.web import (
    BackupFilesCheck,
    CrlfInjectionCheck,
    CsrfCheck,
    HostHeaderInjectionCheck,
    HttpMethodsCheck,
    NoSqlInjectionCheck,
    PathTraversalCheck,
    XxeCheck,
)
from ombh.scope import ScopeGuard, ScopePolicy


class _Handler(BaseHTTPRequestHandler):
    trace_enabled = True

    def log_message(self, *args):
        return

    def _send(self, status, body, headers=None, content_type="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        allow = "GET, POST, OPTIONS, TRACE, PUT, DELETE" if self.trace_enabled else "GET, POST, OPTIONS"
        self._send(204, "", {"Allow": allow})

    def do_TRACE(self):
        if self.trace_enabled:
            self._send(200, self.headers.get("X-Ombh-Trace", ""), content_type="text/plain")
        else:
            self._send(405, "not allowed", content_type="text/plain")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        q = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
        if path == "/":
            xfh = self.headers.get("X-Forwarded-Host", "")
            body = f"<html><body>home {xfh}</body></html>" if xfh else "<html><body>home</body></html>"
            return self._send(200, body)
        if path == "/download":
            value = q.get("file", "")
            if "etc/passwd" in value and "missing" not in value:
                return self._send(200, "root:x:0:0:root:/root:/bin/sh\n", content_type="text/plain")
            return self._send(404, "missing", content_type="text/plain")
        if path == "/search":
            value = q.get("q", "")
            if "\r\n" in value:
                return self._send(200, "ok", {"X-Ombh-Injected": "ombh-crlf-yes"})
            return self._send(200, f"results for {value}")
        if path == "/items":
            value = q.get("q", "")
            if "$ne" in value or "$gt" in value:
                return self._send(500, "MongoError: unknown top level operator: $ne", content_type="text/plain")
            return self._send(200, "[]", content_type="application/json")
        if path == "/backup.sql":
            return self._send(200, "CREATE TABLE users (id INT); INSERT INTO users VALUES (1);", content_type="application/octet-stream")
        if path == "/multi-cookie":
            # A CSRF double-submit cookie (no HttpOnly, by design) alongside a
            # fully-flagged session cookie.
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            body = b"<html><body>home</body></html>"
            self.send_header("Content-Length", str(len(body)))
            self.send_header(
                "Set-Cookie",
                "XSRF-TOKEN=abc123; expires=Fri, 25 Dec 2026 04:55:24 GMT; Max-Age=7200; path=/; secure; samesite=lax",
            )
            self.send_header(
                "Set-Cookie",
                "session=def456; expires=Fri, 25 Dec 2026 04:55:24 GMT; Max-Age=7200; path=/; secure; httponly; samesite=lax",
            )
            self.end_headers()
            self.wfile.write(body)
            return
        return self._send(404, "not found", content_type="text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode(errors="replace")
        if urlparse(self.path).path == "/xml":
            if "DOCTYPE" in body and "&xxe;" in body:
                return self._send(200, "root:x:0:0:root:/root:/bin/sh", content_type="text/plain")
            return self._send(200, "parsed", content_type="text/plain")
        return self._send(404, "not found", content_type="text/plain")


class WebChecksTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def make_ctx(self, recipe=None, discovery=None, base_url=None):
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
            base_url=base_url or self.base,
            client=client,
            guard=guard,
            recipe=recipe or {},
            discovery=discovery or DiscoveryResult(),
            active=True,
        )

    def test_new_checks_are_registered(self):
        names = all_check_names()
        for expected in ("http_methods", "path_traversal", "crlf_injection", "host_header", "csrf", "backup_files", "nosqli", "xxe"):
            self.assertIn(expected, names)

    def test_http_methods_detects_trace_and_dangerous_methods(self):
        findings = HttpMethodsCheck().run(self.make_ctx())
        classes = {f.bug_class for f in findings}
        self.assertIn("misconfig.trace_enabled", classes)
        self.assertIn("misconfig.dangerous_methods", classes)

    def test_http_methods_quiet_when_clean(self):
        original = _Handler.trace_enabled
        _Handler.trace_enabled = False
        try:
            findings = HttpMethodsCheck().run(self.make_ctx())
        finally:
            _Handler.trace_enabled = original
        self.assertEqual(findings, [])

    def test_cookie_flags_quiet_for_csrf_token_and_secure_session(self):
        # Regression: XSRF-TOKEN is a CSRF double-submit cookie, read by
        # front-end JS on purpose, so it is correctly NOT HttpOnly even though
        # its name matches the generic "token" session pattern; it still needs
        # Secure+SameSite, both present here. The session cookie has all three
        # flags. Neither should be reported as missing anything.
        findings = CookieFlagsCheck().run(self.make_ctx(base_url=f"{self.base}/multi-cookie"))
        self.assertEqual(findings, [])

    def test_cookie_flags_csrf_cookie_names(self):
        resp = Response(url="https://app.example.test/", method="GET", status=200)
        flags = {"secure": "", "samesite": "Lax"}
        inspect = CookieFlagsCheck()._inspect
        for name in ("XSRF-TOKEN", "csrftoken", "csrfToken", "_csrf", "csrf-token", "csrf_token", "_csrf_token"):
            with self.subTest(name=name):
                self.assertIsNone(inspect(resp, name, flags))
                # Only HttpOnly is waived: a missing Secure flag is still reported.
                finding = inspect(resp, name, {"samesite": "Lax"})
                self.assertIsNotNone(finding)
                self.assertIn("missing flags: Secure", finding.title)
        for name in ("session_token", "auth_token", "csrftoken_session", "csrf_access_token"):
            with self.subTest(name=name):
                finding = inspect(resp, name, flags)
                self.assertIsNotNone(finding)
                self.assertIn("HttpOnly", finding.title)

    def test_path_traversal_detects_passwd_disclosure(self):
        discovery = DiscoveryResult(endpoints=[DiscoveredEndpoint("GET", f"{self.base}/download", params=["file"])])
        findings = PathTraversalCheck().run(self.make_ctx(discovery=discovery))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].parameter, "file")

    def test_path_traversal_ignores_unrelated_params(self):
        discovery = DiscoveryResult(endpoints=[DiscoveredEndpoint("GET", f"{self.base}/search", params=["q"])])
        self.assertEqual(PathTraversalCheck().run(self.make_ctx(discovery=discovery)), [])

    def test_crlf_detects_injected_header(self):
        discovery = DiscoveryResult(endpoints=[DiscoveredEndpoint("GET", f"{self.base}/search", params=["q"])])
        findings = CrlfInjectionCheck().run(self.make_ctx(discovery=discovery))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].bug_class, "injection.crlf")

    def test_host_header_detects_reflection(self):
        findings = HostHeaderInjectionCheck().run(self.make_ctx())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].parameter, "X-Forwarded-Host")

    def test_csrf_flags_form_without_token(self):
        discovery = DiscoveryResult(forms=[{"url": f"{self.base}/profile", "method": "POST", "inputs": [{"name": "email"}]}])
        findings = CsrfCheck().run(self.make_ctx(discovery=discovery))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].bug_class, "csrf.missing_token")

    def test_csrf_ignores_form_with_token_and_get_form(self):
        discovery = DiscoveryResult(
            forms=[
                {"url": f"{self.base}/profile", "method": "POST", "inputs": [{"name": "email"}, {"name": "csrf_token"}]},
                {"url": f"{self.base}/search", "method": "GET", "inputs": [{"name": "q"}]},
            ]
        )
        self.assertEqual(CsrfCheck().run(self.make_ctx(discovery=discovery)), [])

    def test_backup_files_detects_sql_dump(self):
        findings = BackupFilesCheck().run(self.make_ctx())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertTrue(findings[0].url.endswith("/backup.sql"))

    def test_nosqli_detects_mongo_error(self):
        discovery = DiscoveryResult(endpoints=[DiscoveredEndpoint("GET", f"{self.base}/items", params=["q"])])
        findings = NoSqlInjectionCheck().run(self.make_ctx(discovery=discovery))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].bug_class, "injection.nosql")

    def test_xxe_requires_recipe_endpoint(self):
        self.assertEqual(XxeCheck().run(self.make_ctx()), [])

    def test_xxe_detects_file_disclosure(self):
        findings = XxeCheck().run(self.make_ctx(recipe={"xxe": {"endpoints": ["/xml"]}}))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")

    def test_active_checks_excluded_from_safe_mode(self):
        names = {c.name for c in get_checks(active=False)}
        self.assertNotIn("http_methods", names)
        self.assertIn("backup_files", names)
        self.assertIn("csrf", names)


if __name__ == "__main__":
    unittest.main()
