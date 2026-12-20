import base64
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from ombh.http import HttpClient
from ombh.scanner.base import DiscoveredEndpoint, DiscoveryResult, ScanContext, all_check_names
from ombh.scanner.languages import DeserializationCheck, StackTraceCheck, XsltInjectionCheck
from ombh.scope import ScopeGuard, ScopePolicy

PICKLE_BYTES = bytes([0x80, 0x04, 0x95, 0x05, 0, 0, 0, 0, 0, 0, 0, 0x94, 0x2E])
MARSHAL_BYTES = bytes([0x04, 0x08, 0x7B, 0x00])


class _Handler(BaseHTTPRequestHandler):
    language_body = {
        "/py": 'Traceback (most recent call last):\n  File "app.py", line 42, in index\nValueError: bad',
        "/php": "Fatal error: Uncaught TypeError in /var/www/index.php on line 12",
        "/ruby": "ActionController::ParameterMissing (param is missing): app/controllers/users.rb:23:in `create'",
        "/aspnet": "Server Error in '/' Application. System.NullReferenceException: Object reference not set. at Default.aspx.cs:line 42",
        "/classic": "Microsoft VBScript runtime error '800a000d' Type mismatch: /login.asp, line 12",
        "/java": "java.lang.NullPointerException\n\tat com.example.App.handle(App.java:88)",
        "/node": "ReferenceError: foo is not defined\n    at Object.<anonymous> (/app/server.js:10:5)",
        "/go": "panic: runtime error: invalid memory address or nil pointer dereference\n\ngoroutine 1 [running]:\nmain.handler()\n\t/app/main.go:42 +0x1d",
        "/perl": "Can't locate Foo/Bar.pm in @INC at /app/index.pl line 12.",
    }

    def log_message(self, *args):
        return

    def _send(self, status, body, content_type="text/html", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path in self.language_body:
            value = (qs.get("q") or [""])[0]
            if any(ch in value for ch in "'\"{}]"):
                self._send(500, self.language_body[parsed.path])
            else:
                self._send(200, "ok")
            return
        if parsed.path == "/xslt":
            style = (qs.get("style") or [""])[0]
            if "<xsl:" in style:
                self._send(500, "XSLTProcessor::importStylesheet(): stylesheet parse error", "text/plain")
            else:
                self._send(200, "compiled")
            return
        if parsed.path == "/xslt-eval":
            style = (qs.get("style") or [""])[0]
            if "7*7" in style and "<xsl:" in style:
                self._send(200, "ombh49:49")
            else:
                self._send(200, "compiled")
            return
        if parsed.path == "/serial":
            pickle_b64 = base64.b64encode(PICKLE_BYTES).decode()
            self._send(
                200,
                f"<html><body>session={pickle_b64} !ruby/object:Gem::Requirement</body></html>",
                "text/html",
                {"Set-Cookie": 'profile=O:8:"stdClass":0:{}; Path=/'},
            )
            return
        if parsed.path == "/marshal":
            marshal_b64 = base64.b64encode(MARSHAL_BYTES).decode()
            self._send(200, f"<html><body>state={marshal_b64}</body></html>")
            return
        if parsed.path == "/serial-java":
            java_b64 = base64.b64encode(bytes.fromhex("aced000574000474657374")).decode()
            self._send(200, f"<html><body>data={java_b64}</body></html>")
            return
        if parsed.path == "/serial-dotnet":
            self._send(200, "<html><body>state=AAEAAAD/////AQAAAAAAAAAMAgAAAFRlc3Q=</body></html>")
            return
        if parsed.path == "/serial-node":
            self._send(200, '<html><body>{"rce":"_$$ND_FUNC$$_function(){return 1}()"}</body></html>')
            return
        self._send(200, "<html><body>clean</body></html>")


class LanguageCheckTests(unittest.TestCase):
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
        for expected in ("stack_traces", "xslt", "deserialization"):
            self.assertIn(expected, names)

    def test_stack_trace_languages_detected(self):
        expected = {
            "/py": "Python", "/php": "PHP", "/ruby": "Ruby", "/aspnet": "ASP.NET",
            "/classic": "Classic ASP", "/java": "Java", "/node": "Node.js",
            "/go": "Go", "/perl": "Perl",
        }
        for path, language in expected.items():
            with self.subTest(path=path):
                ep = DiscoveredEndpoint("GET", f"{self.base}{path}", params=["q"])
                findings = StackTraceCheck().run(self.make_ctx(DiscoveryResult(endpoints=[ep])))
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].bug_class, "exposure.stack_trace")
                self.assertIn(language, findings[0].title)

    def test_stack_trace_quiet_on_clean(self):
        ep = DiscoveredEndpoint("GET", f"{self.base}/clean", params=["q"])
        self.assertEqual(StackTraceCheck().run(self.make_ctx(DiscoveryResult(endpoints=[ep]))), [])

    def test_xslt_error_and_eval_detected(self):
        ep = DiscoveredEndpoint("GET", f"{self.base}/xslt", params=["style"])
        findings = XsltInjectionCheck().run(self.make_ctx(DiscoveryResult(endpoints=[ep])))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].bug_class, "injection.xslt")
        self.assertEqual(findings[0].severity, "high")
        ep_eval = DiscoveredEndpoint("GET", f"{self.base}/xslt-eval", params=["style"])
        eval_findings = XsltInjectionCheck().run(self.make_ctx(DiscoveryResult(endpoints=[ep_eval])))
        self.assertEqual(len(eval_findings), 1)
        self.assertIn("evaluated", eval_findings[0].description)

    def test_xslt_quiet_on_clean(self):
        ep = DiscoveredEndpoint("GET", f"{self.base}/clean", params=["style"])
        self.assertEqual(XsltInjectionCheck().run(self.make_ctx(DiscoveryResult(endpoints=[ep]))), [])

    def test_deserialization_markers_detected(self):
        discovery = DiscoveryResult(
            pages=[
                f"{self.base}/serial", f"{self.base}/marshal",
                f"{self.base}/serial-java", f"{self.base}/serial-dotnet", f"{self.base}/serial-node",
            ]
        )
        findings = DeserializationCheck().run(self.make_ctx(discovery))
        tags = {tag for f in findings for tag in f.tags}
        self.assertIn("php serialize()", tags)
        self.assertIn("ruby yaml", tags)
        self.assertIn("python pickle", tags)
        self.assertIn("ruby marshal", tags)
        self.assertIn("java serialized", tags)
        self.assertIn(".net binaryformatter", tags)
        self.assertIn("node.js node-serialize", tags)
        for finding in findings:
            self.assertEqual(finding.bug_class, "deserialization.untrusted")

    def test_deserialization_quiet_on_clean(self):
        self.assertEqual(DeserializationCheck().run(self.make_ctx()), [])


if __name__ == "__main__":
    unittest.main()
