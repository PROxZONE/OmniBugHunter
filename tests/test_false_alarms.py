"""Harmless pages that look like a flaw at first sight must stay quiet, and the real flaw next to them must be found."""

import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from ombh.scanner.engine import run_scan
from ombh.scope import ScopePolicy


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_GET(self):
        split = urlsplit(self.path)
        value = parse_qs(split.query, keep_blank_values=True).get("v", [""])[0]
        status, headers, body = getattr(self, "page_" + split.path.strip("/"), self.page_none)(value)
        data = body.encode()
        self.send_response(status)
        for name, text in {"Content-Type": "text/html", "Content-Length": str(len(data)), **headers}.items():
            self.send_header(name, text)
        self.end_headers()
        self.wfile.write(data)

    def page_none(self, value):
        return 404, {}, "not found"

    def page_moved(self, value):
        """A redirect page with an unencoded link. Browsers never show it."""
        return 302, {"Location": "/none"}, f"<a href='{value}'>moved</a>"

    def page_shown(self, value):
        return 200, {}, f"<a href='{value}'>link</a>"

    def page_header(self, value):
        """Cuts the last character and refuses line breaks. That has nothing to do with objects."""
        return (500, {}, "error") if "\n" in value[:-1] else (200, {}, "ok")

    def page_object(self, value):
        """Answers like pickle.loads() without running anything."""
        return (200, {}, "loaded") if re.fullmatch(r"V[^\n]*\n\.", value) else (500, {}, "error")


class FalseAlarmTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def found(self, check, page):
        # This permission does not cover time delays, so only the comparison of answers counts.
        program = {"type": "owner", "reference": "test", "government": True}
        policy = ScopePolicy(engagement="t", targets=[self.base], authorized=True, authorization_note="own", allow_local=True, max_rps=0, program=program)
        result = run_scan(policy, recipe={"endpoints": [{"url": f"/{page}", "params": {"v": "abc"}}]}, active=True, check_names=[check])
        self.assertEqual(result.stats.errors, [])
        return [f for f in result.findings if f"/{page}" in f.url]

    def test_script_in_a_redirect_page_is_not_shown(self):
        self.assertEqual(self.found("xss", "moved"), [])
        self.assertEqual(len(self.found("xss", "shown")), 1)

    def test_refused_line_break_is_not_deserialization(self):
        self.assertEqual(self.found("unsafe_deserialization", "header"), [])
        self.assertEqual(len(self.found("unsafe_deserialization", "object")), 1)


if __name__ == "__main__":
    unittest.main()
