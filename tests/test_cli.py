import json
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from ombh.lab.app import make_server

ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args, timeout=60):
    return subprocess.run([sys.executable, "-m", "ombh", *args], cwd=ROOT, capture_output=True, text=True, timeout=timeout)


class CliTests(unittest.TestCase):
    def test_help_and_providers(self):
        r = run_cli("--help")
        self.assertEqual(r.returncode, 0)
        for cmd in ("scan", "hunt", "triage", "report", "eval", "lab", "providers", "scope-check"):
            self.assertIn(cmd, r.stdout)
        r = run_cli("providers")
        self.assertEqual(r.returncode, 0)
        for provider in ("openai", "anthropic", "gemini", "openrouter", "groq", "deepseek", "ollama", "litellm"):
            self.assertIn(provider, r.stdout)

    def test_missing_recipe_stops_the_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps({"engagement": "t", "targets": ["http://127.0.0.1:9"], "authorized": True, "authorization_note": "own", "allow_local": True}))
            r = run_cli("scan", "--scope", str(scope), "--recipe", str(Path(tmp) / "typo.json"))
            self.assertEqual(r.returncode, 2)
            self.assertIn("cannot read the recipe file", r.stderr)

    def test_scope_check_allow_and_deny(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps({"engagement": "t", "targets": ["https://app.example.com"], "authorized": True, "authorization_note": "program", "exclude": ["/delete"]}))
            ok = run_cli("scope-check", "--scope", str(scope), "--url", "https://app.example.com/api/x")
            self.assertEqual(ok.returncode, 0)
            self.assertIn("ALLOWED", ok.stdout)
            bad = run_cli("scope-check", "--scope", str(scope), "--url", "https://other.com/")
            self.assertEqual(bad.returncode, 1)
            self.assertIn("DENIED", bad.stdout)
            excluded = run_cli("scope-check", "--scope", str(scope), "--url", "https://app.example.com/delete/1")
            self.assertEqual(excluded.returncode, 1)
            scope.write_text(json.dumps({"engagement": "t", "targets": ["https://app.example.com"], "authorized": False, "authorization_note": ""}))
            unauth = run_cli("scope-check", "--scope", str(scope), "--url", "https://app.example.com/")
            self.assertEqual(unauth.returncode, 1)
            self.assertIn("DENIED", unauth.stdout)

    def test_scan_report_and_h1_pipeline(self):
        server = make_server("127.0.0.1", 0)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                scope = tmp / "scope.json"
                scope.write_text(json.dumps({"engagement": "cli-test", "targets": [base], "authorized": True, "authorization_note": "local lab", "allow_local": True, "max_rps": 100, "max_requests": 500}))
                findings = tmp / "findings.json"
                report = tmp / "report.md"
                sarif = tmp / "out.sarif"
                r = run_cli("scan", "--scope", str(scope), "--active", "--checks", "headers,auth", "--out", str(findings), "--report", str(report), "--sarif", str(sarif), "--quiet")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(findings.exists())
                data = json.loads(findings.read_text())
                self.assertGreaterEqual(data["count"], 3)
                self.assertTrue(report.exists())
                self.assertIn("# Bug Bounty Report — cli-test", report.read_text())
                sarif_data = json.loads(sarif.read_text())
                self.assertEqual(sarif_data["runs"][0]["tool"]["driver"]["name"], "OmniBugHunter")

                h1 = tmp / "submission.md"
                r2 = run_cli("report", "--findings", str(findings), "--format", "h1", "--out", str(h1))
                self.assertEqual(r2.returncode, 2)  # multiple findings: h1 requires exactly one
                # single-finding store for h1
                one = tmp / "one.json"
                one.write_text(json.dumps({"version": 1, "findings": [data["findings"][0]]}))
                r3 = run_cli("report", "--findings", str(one), "--format", "h1", "--out", str(h1))
                self.assertEqual(r3.returncode, 0, r3.stderr)
                self.assertIn("### Steps To Reproduce", h1.read_text())

                r4 = run_cli("report", "--findings", str(findings), "--format", "sarif", "--out", str(tmp / "r2.sarif"))
                self.assertEqual(r4.returncode, 0, r4.stderr)
                self.assertEqual(json.loads((tmp / "r2.sarif").read_text())["version"], "2.1.0")
        finally:
            server.shutdown()
            server.server_close()

    def test_hunt_without_model_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps({"engagement": "t", "targets": ["http://127.0.0.1:1"], "authorized": True, "authorization_note": "local", "allow_local": True}))
            env_keys_clear = {k: "" for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY", "DEEPSEEK_API_KEY", "MISTRAL_API_KEY", "TOGETHER_API_KEY", "XAI_API_KEY", "FIREWORKS_API_KEY")}
            import os

            env = dict(os.environ)
            env.update(env_keys_clear)
            r = subprocess.run([sys.executable, "-m", "ombh", "hunt", "--scope", str(scope), "--out", str(Path(tmp) / "f.json")], cwd=ROOT, capture_output=True, text=True, timeout=60, env=env)
            self.assertEqual(r.returncode, 2)
            self.assertIn("no LLM provider configured", r.stderr)

    def test_lab_route_dispatch_handles_known_and_unknown_routes(self):
        server = make_server("127.0.0.1", 0)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(urllib.error.HTTPError) as unknown_get:
                urllib.request.urlopen(base + "/not-a-route", timeout=5)
            self.assertEqual(unknown_get.exception.code, 404)

            unknown_post = urllib.request.Request(
                base + "/not-a-route",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as missing_post:
                urllib.request.urlopen(unknown_post, timeout=5)
            self.assertEqual(missing_post.exception.code, 404)

            quote = urllib.request.Request(
                base + "/api/quote",
                data=json.dumps({"product_id": 1, "quantity": 2, "price": 0.01}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(quote, timeout=5) as resp:
                body = json.loads(resp.read())
                self.assertEqual(resp.status, 200)
            self.assertTrue(body["ok"])
            self.assertEqual(body["quantity"], 2)
            self.assertGreater(body["unit_price"], 0.01)
            self.assertEqual(body["total"], round(body["unit_price"] * 2, 2))
        finally:
            server.shutdown()
            server.server_close()

    def test_unauthorized_scope_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps({"engagement": "t", "targets": ["http://127.0.0.1:9"], "authorized": False, "authorization_note": ""}))
            r = run_cli("scan", "--scope", str(scope), "--quiet", "--out", str(Path(tmp) / "f.json"))
            self.assertEqual(r.returncode, 2)
            self.assertIn("scope error", r.stderr)


if __name__ == "__main__":
    unittest.main()
