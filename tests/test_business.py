import threading
import unittest

from ombh.evals import build_lab_policy, build_lab_recipe
from ombh.lab.app import make_server
from ombh.scanner.engine import run_scan


class BusinessLogicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server("127.0.0.1", 0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.result = run_scan(build_lab_policy(cls.base), recipe=build_lab_recipe(), active=True, check_names=["business_logic"])

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _by_class(self):
        out = {}
        for f in self.result.findings:
            out.setdefault(f.bug_class, []).append(f)
        return out

    def test_price_tampering_detected_on_unsafe_flow(self):
        findings = self._by_class().get("business_logic.price_tampering", [])
        self.assertGreaterEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.severity, "critical")
        self.assertEqual(f.parameter, "price")
        self.assertIn("/api/checkout", f.url)
        self.assertEqual(f.confidence, "confirmed")
        self.assertTrue(any("price=0" in (ev.get("notes") or "") or "zero price" in (ev.get("notes") or "") for ev in f.evidence))

    def test_quantity_variants_detected(self):
        by_class = self._by_class()
        qty = by_class.get("business_logic.quantity_tampering", [])
        self.assertGreaterEqual(len(qty), 1)
        self.assertEqual(qty[0].parameter, "quantity")
        self.assertTrue(any(("negative quantity" in (ev.get("notes") or "") or "zero quantity" in (ev.get("notes") or "")) for ev in qty[0].evidence))
        limit = by_class.get("business_logic.quantity_limit_bypass", [])
        self.assertEqual(len(limit), 1)
        self.assertIn("1000000000", limit[0].description)

    def test_duplicate_json_key_pollution_detected(self):
        dup = self._by_class().get("business_logic.parameter_pollution", [])
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0].severity, "high")

    def test_race_condition_detected(self):
        race = self._by_class().get("race_condition.toctou", [])
        self.assertEqual(len(race), 1)
        self.assertIn("Race condition", race[0].title)
        self.assertEqual(race[0].severity, "high")

    def test_safe_quote_flow_produces_no_findings(self):
        unsafe = [f for f in self.result.findings if "/api/quote" in f.url]
        self.assertEqual(unsafe, [], f"safe flow produced findings: {[f.title for f in unsafe]}")
        # the safe flow causes requests, so it was actually exercised
        self.assertGreater(self.result.stats.requests_made, 40)


if __name__ == "__main__":
    unittest.main()
