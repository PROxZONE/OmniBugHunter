"""Request smuggling by timing, against stand-ins for one server and for two servers that disagree."""

import re
import socket
import threading
import time
import unittest
from unittest import mock

from ombh.http import HttpClient
from ombh.scanner import smuggling
from ombh.scanner.base import ScanContext, get_checks
from ombh.scope import ScopeGuard, ScopePolicy

WAIT = 0.6


class Chain:
    """``reader`` decides when a request is complete: 'length', 'chunked', 'cl.te', 'te.cl' or 'strict'."""

    def __init__(self, reader, only_header=None, slow=0.0):
        self.reader, self.only_header, self.slow = reader, only_header, slow
        self.raw = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        with conn:
            conn.settimeout(3)
            data = b""
            try:
                while True:
                    more = conn.recv(4096)
                    if not more:
                        return
                    data += more
                    status = self._complete(data)
                    if status:
                        self.raw.append(data)
                        time.sleep(self.slow)
                        conn.sendall(f"HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
                        return
            except OSError:
                pass

    def _complete(self, data):
        head, split, body = data.partition(b"\r\n\r\n")
        if not split:
            return 0
        length = int(re.search(rb"Content-Length: (\d+)", head)[1])
        chunked = b"Transfer-Encoding" in head and (self.only_header is None or self.only_header in head)
        by_length = len(body) >= length

        def by_chunks(text):
            while True:
                size, found, rest = text.partition(b"\r\n")
                if not found:
                    return 0
                if not re.fullmatch(rb"[0-9a-fA-F]+", size):
                    return 400
                number = int(size, 16)
                if len(rest) < number + 2:
                    return 0
                if number == 0:
                    return 200
                text = rest[number + 2 :]

        if not chunked or self.reader == "length":
            return 200 if by_length else 0
        if self.reader == "strict":
            return 400
        if self.reader == "chunked":
            return by_chunks(body)
        if self.reader == "cl.te":  # the front passes on what the length says, the back reads chunks
            return by_chunks(body[:length]) if by_length else 0
        if not by_chunks(body):
            return 0
        end = body.index(b"0\r\n\r\n") + 5 if b"0\r\n\r\n" in body else len(body)
        return 200 if len(body[:end]) >= length else 0  # te.cl


@mock.patch.object(smuggling, "_WAIT", WAIT)
class SmugglingTests(unittest.TestCase):
    def scan(self, *args, depth="normal", **options):
        chain = Chain(*args, **options)
        self.addCleanup(chain.listener.close)
        policy = ScopePolicy(engagement="t", targets=[f"http://127.0.0.1:{chain.port}"], authorized=True, authorization_note="own test server", allow_local=True, max_rps=0, max_requests=5000)
        guard = ScopeGuard(policy, active=True)
        ctx = ScanContext(base_url=policy.targets[0] + "/", client=HttpClient(guard), guard=guard, active=True, depth=depth)
        return smuggling.SmugglingCheck().run(ctx), chain, guard

    def test_front_length_back_chunked(self):
        findings, chain, guard = self.scan("cl.te")
        self.assertEqual([(f.parameter, f.severity, f.confidence) for f in findings], [("CL.TE", "high", "likely")])
        self.assertGreater(guard.requests_made, 5)  # hand-written requests count against the budget too
        self.assertFalse([r for r in chain.raw if r.count(b"HTTP/1.1") > 1])  # never a second request inside

    def test_front_chunked_back_length(self):
        self.assertEqual([f.parameter for f in self.scan("te.cl")[0]], ["TE.CL"])

    def test_hidden_header_needs_deep_mode(self):
        header = b"Transfer-Encoding:\tchunked"
        self.assertEqual(self.scan("cl.te", only_header=header)[0], [])
        found = self.scan("cl.te", only_header=header, depth="deep")[0]
        self.assertIn("\\t", found[0].description)

    def test_servers_that_agree_are_quiet(self):
        for reader in ("length", "chunked", "strict"):
            with self.subTest(reader):
                self.assertEqual(self.scan(reader, depth="deep")[0], [])

    def test_slow_server_is_not_a_finding(self):
        self.assertEqual(self.scan("length", slow=WAIT * 0.7)[0], [])

    def test_needs_permission_for_delays(self):
        check = next(c for c in get_checks(["smuggling"], active=True))
        self.assertEqual(check.needs, ("time_based",))


if __name__ == "__main__":
    unittest.main()
