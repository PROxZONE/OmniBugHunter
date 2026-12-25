"""Named TLS attacks against a stand-in server with chosen flaws, and against a real OpenSSL server."""

import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from ombh.http import HttpClient
from ombh.scanner import tls_attacks
from ombh.scanner.base import ScanContext, get_checks
from ombh.scope import ScopeGuard, ScopePolicy

# A 1024-bit test key made for this file; it protects nothing.
P = 2**521 - 1
Q = 2**607 - 1
N, E = P * Q, 65537
D = pow(E, -1, (P - 1) * (Q - 1))


def der(tag, body):
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x82]) + struct.pack(">H", len(body))
    return bytes([tag]) + size + body


def certificate(modulus=N):
    def number(value):
        return der(2, b"\0" + value.to_bytes((value.bit_length() + 7) // 8, "big"))

    key = der(3, b"\0" + der(0x30, number(modulus) + number(E)))
    return der(0x30, der(0x30, bytes.fromhex("06092a864886f70d0101010500")) + key)


class OldServer:
    """Speaks just enough TLS to show one flaw. It never encrypts anything."""

    def __init__(self, *, versions=(0x0303,), ciphers=(0x002F,), heartbeat="", sslv2=False, compress=False, dh_bits=2048, scsv=True, robot=False, modulus=N, renegotiation=True):
        self.__dict__.update({k: v for k, v in locals().items() if k != "self"})
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def close(self):
        self.listener.close()

    def _loop(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        with conn:
            conn.settimeout(5)
            try:
                self._talk(conn)
            except (OSError, IndexError, struct.error):
                pass

    @staticmethod
    def _record(conn):
        head = b""
        while len(head) < 5:
            more = conn.recv(5 - len(head))
            if not more:
                raise ConnectionError
            head += more
        size, body = struct.unpack(">H", head[3:])[0], b""
        while len(body) < size:
            more = conn.recv(size - len(body))
            if not more:
                raise ConnectionError
            body += more
        return head[0], body

    def _alert(self, conn, code):
        conn.sendall(b"\x15\x03\x03\x00\x02\x02" + bytes([code]))

    def _talk(self, conn):
        if conn.recv(1, socket.MSG_PEEK)[0] & 0x80:
            conn.recv(4096)
            if self.sslv2:
                body = b"\x04\x00\x01\x00\x02" + struct.pack(">HHH", 0, 3, 16) + b"\x07\x00\xc0" + bytes(16)
                conn.sendall(struct.pack(">H", 0x8000 | len(body)) + body)
            return
        _, hello = self._record(conn)
        wanted = struct.unpack(">H", hello[4:6])[0]
        at = 39 + hello[38]
        size = struct.unpack(">H", hello[at : at + 2])[0]
        offered = [struct.unpack(">H", hello[i : i + 2])[0] for i in range(at + 2, at + 2 + size, 2)]
        at += 2 + size
        compression = hello[at + 1 : at + 1 + hello[at]]
        if wanted not in self.versions or (self.scsv and 0x5600 in offered and wanted < max(self.versions)):
            return self._alert(conn, 86 if 0x5600 in offered else 70)
        cipher = next((c for c in self.ciphers if c in offered), None)
        if cipher is None:
            return self._alert(conn, 40)
        extensions = (b"\xff\x01\x00\x01\x00" if self.renegotiation else b"") + (b"\x00\x0f\x00\x01\x01" if self.heartbeat else b"")
        version = struct.pack(">H", wanted)
        messages = b"\x02" + self._sized(version + bytes(32) + b"\0" + struct.pack(">HB", cipher, int(self.compress and 1 in compression)) + struct.pack(">H", len(extensions)) + extensions)
        cert = certificate(self.modulus)
        messages += b"\x0b" + self._sized(self._three(len(cert) + 3) + self._three(len(cert)) + cert)
        if cipher in (0x0033, 0x0039, 0x0014):
            bits = 512 if cipher == 0x0014 else self.dh_bits
            prime = ((1 << bits) - 1).to_bytes(bits // 8, "big")
            messages += b"\x0c" + self._sized(struct.pack(">H", len(prime)) + prime + b"\0\1\2" + b"\0\1\4" + b"\0\0")
        messages += b"\x0e" + self._sized(b"")
        for start in range(0, len(messages), 300):  # several records per message, like real servers do
            part = messages[start : start + 300]
            conn.sendall(b"\x16" + version + struct.pack(">H", len(part)) + part)
        kind, body = self._record(conn)
        if kind == 0x18:
            claimed = struct.unpack(">H", body[1:3])[0]
            if self.heartbeat == "bleeding":
                answer = b"\x02" + body[1:3] + (body[3:] + b"SECRET" * 9)[:claimed] + bytes(16)
                conn.sendall(b"\x18" + version + struct.pack(">H", len(answer)) + answer)
            conn.recv(1)
        elif kind == 0x16 and body[0] == 0x10:
            plain = pow(int.from_bytes(body[6:], "big"), D, N).to_bytes((N.bit_length() + 7) // 8, "big")
            if self.robot and not plain.startswith(b"\x00\x02"):
                return self._alert(conn, 51)
            self._alert(conn, 20)

    @staticmethod
    def _three(value):
        return struct.pack(">I", value)[1:]

    def _sized(self, body):
        return self._three(len(body)) + body


def scan(port):
    policy = ScopePolicy(engagement="t", targets=[f"https://127.0.0.1:{port}"], authorized=True, authorization_note="own test server", allow_local=True, max_rps=0, max_requests=5000, timeout=1.5)
    guard = ScopeGuard(policy, active=True)
    ctx = ScanContext(base_url=policy.targets[0], client=HttpClient(guard), guard=guard, active=True)
    return tls_attacks.TlsAttackCheck().run(ctx)


class NamedTlsTests(unittest.TestCase):
    def found(self, **flaws):
        server = OldServer(**flaws)
        self.addCleanup(server.close)
        findings = scan(server.port)
        return {f.parameter: f for f in findings if f.parameter != "small-key"}

    def test_each_flaw_is_named(self):
        cases = {
            "heartbleed": dict(heartbeat="bleeding"),
            "drown": dict(sslv2=True),
            "crime": dict(compress=True),
            "logjam": dict(ciphers=(0x002F, 0x0033), dh_bits=1024),
            "downgrade": dict(versions=(0x0301, 0x0303), scsv=False),
            "robot": dict(robot=True),
            "renegotiation": dict(renegotiation=False),
        }
        for name, flaws in cases.items():
            with self.subTest(name):
                self.assertEqual(set(self.found(**flaws)), {name})

    def test_fixed_servers_are_quiet(self):
        for flaws in ({}, dict(heartbeat="fixed"), dict(ciphers=(0x0033,), dh_bits=2048), dict(versions=(0x0301, 0x0302, 0x0303))):
            with self.subTest(flaws):
                self.assertEqual(self.found(**flaws), {})

    def test_export_diffie_hellman_is_worse(self):
        hit = self.found(ciphers=(0x002F, 0x0014))["logjam"]
        self.assertEqual(hit.severity, "high")
        self.assertIn("512", hit.title)

    def test_leaked_memory_never_reaches_the_report(self):
        hit = self.found(heartbeat="bleeding")["heartbleed"]
        self.assertEqual((hit.severity, hit.confidence), ("critical", "confirmed"))
        self.assertNotIn("SECRET", hit.to_json())

    def test_needs_active_mode(self):
        self.assertNotIn("tls_attacks", [c.name for c in get_checks(active=False)])


class KeyTests(unittest.TestCase):
    def test_reads_the_key_from_a_certificate(self):
        self.assertEqual(tls_attacks.rsa_key(certificate()), (N, E))
        self.assertIsNone(tls_attacks.rsa_key(b"\x30\x03\x02\x01\x05"))
        self.assertIsNone(tls_attacks.rsa_key(bytes.fromhex("06092a864886f70d010101")))

    def test_roca_pattern(self):
        product = 1
        for prime in tls_attacks._ROCA_PRIMES:
            product *= prime
        flawed = product * 12345678901234567890 + pow(65537, 991, product)
        self.assertTrue(tls_attacks.has_roca_fingerprint(flawed))
        self.assertFalse(tls_attacks.has_roca_fingerprint(N))


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl program")
class RealServerTests(unittest.TestCase):
    """A real TLS library must not trigger the attack checks by accident."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def serve(self, *options, bits=2048):
        folder = Path(self.dir.name)
        key, cert = folder / f"{bits}.key", folder / f"{bits}.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", f"rsa:{bits}", "-nodes", "-keyout", key, "-out", cert, "-days", "30", "-subj", "/CN=localhost"], check=True, capture_output=True)
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        process = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-key", key, "-cert", cert, "-www", *options], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return port
            except OSError:
                time.sleep(0.1)
        self.fail("openssl s_server did not start")

    def test_default_server_is_quiet(self):
        self.assertEqual([f.title for f in scan(self.serve())], [])

    def test_rsa_key_exchange_without_robot(self):
        self.assertEqual([f.title for f in scan(self.serve("-tls1_2", "-cipher", "AES128-SHA:AES256-GCM-SHA384"))], [])

    def test_weak_group_and_short_key(self):
        params = Path(self.dir.name) / "dh.pem"
        made = subprocess.run(["openssl", "dhparam", "-dsaparam", "-out", params, "1024"], capture_output=True)
        if made.returncode:
            self.skipTest("this openssl does not make short parameters")
        port = self.serve("-tls1_2", "-cipher", "DHE-RSA-AES128-SHA:@SECLEVEL=0", "-dhparam", str(params), bits=1024)
        self.assertEqual({f.parameter for f in scan(port)}, {"logjam", "small-key"})


if __name__ == "__main__":
    unittest.main()
