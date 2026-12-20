import json
import tempfile
import threading
import unittest
from pathlib import Path

from ombh.evals import build_lab_policy, build_lab_recipe, format_eval_summary, load_golden, run_eval, score
from ombh.lab.app import make_server
from ombh.models import Finding
from ombh.scanner.engine import run_scan
from ombh.scope import ScopeGuard, ScopePolicy, ScopeViolation


class ScoreTests(unittest.TestCase):
    def test_score_counts_precision_recall_and_controls(self):
        golden = {
            "cases": [
                {"id": "a", "check": "x", "bug_class": "injection.sql", "url_path": "/search", "param": "q", "min_severity": "high"},
                {"id": "b", "check": "x", "bug_class": "auth.jwt_alg_none", "url_path": "/api/jwt/me", "min_severity": "critical"},
                {"id": "c", "check": "x", "bug_class": "misconfig.missing_header", "url_path": "/", "param": "content-security-policy", "min_severity": "medium", "exact_path": True},
            ],
            "controls": [{"id": "safe", "no_bug_class_prefix": "business_logic.", "url_path": "/api/quote"}],
        }
        findings = [
            Finding(title="sqli", bug_class="injection.sql", severity="high", url="https://t/search", parameter="q"),
            Finding(title="jwt", bug_class="auth.jwt_alg_none", severity="critical", url="https://t/api/jwt/me"),
            Finding(title="csp", bug_class="misconfig.missing_header", severity="medium", url="https://t", parameter="content-security-policy"),
            Finding(title="xfo", bug_class="misconfig.missing_header", severity="medium", url="https://t/", parameter="x-frame-options"),
            Finding(title="bogus", bug_class="injection.sql", severity="low", url="https://t/login", parameter="u"),
        ]
        s = score(findings, golden)
        self.assertEqual(s["true_positives"], 3)
        self.assertEqual(s["false_negatives"], 0)
        self.assertEqual(s["false_positives"], 1)  # only the low/sqlless /login one
        self.assertAlmostEqual(s["precision"], 3 / 4)
        self.assertEqual(s["recall"], 1.0)
        self.assertTrue(s["controls_passed"])

    def test_control_violation_fails(self):
        golden = {"cases": [], "controls": [{"id": "safe", "no_bug_class_prefix": "business_logic.", "url_path": "/api/quote"}]}
        findings = [Finding(title="fp", bug_class="business_logic.price_tampering", severity="critical", url="https://t/api/quote")]
        s = score(findings, golden)
        self.assertFalse(s["controls_passed"])
        self.assertEqual(s["controls"][0]["violations"], ["fp"])

    def test_severity_below_threshold_is_miss(self):
        golden = {"cases": [{"id": "a", "check": "x", "bug_class": "injection.sql", "url_path": "/s", "min_severity": "critical"}], "controls": []}
        findings = [Finding(title="sqli", bug_class="injection.sql", severity="high", url="https://t/s")]
        s = score(findings, golden)
        self.assertEqual(s["true_positives"], 0)
        self.assertEqual(s["false_negatives"], 1)
        self.assertEqual(s["false_positives"], 0)  # belongs to the case but severity too low


class LabEvalTests(unittest.TestCase):
    def test_scope_blocks_lab_without_allow_local(self):
        server = make_server("127.0.0.1", 0)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            policy = ScopePolicy(engagement="x", targets=[base], authorized=True, authorization_note="own", allow_local=False)
            with self.assertRaises(ScopeViolation):
                ScopeGuard(policy).check(base + "/")
        finally:
            server.server_close()

    def test_golden_eval_full_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_eval(active=True, out_path=Path(tmp) / "eval.json")
            self.assertTrue((Path(tmp) / "eval.json").exists())
        s = report["scanner"]
        self.assertEqual(s["false_negatives"], 0, [c["id"] for c in s["cases"] if not c["detected"]])
        self.assertEqual(s["false_positives"], 0, s["false_positive_findings"])
        self.assertEqual(s["precision"], 1.0)
        self.assertEqual(s["recall"], 1.0)
        self.assertTrue(s["controls_passed"])
        self.assertEqual(s["cases_total"], len(load_golden()["cases"]))
        self.assertGreater(report["requests_made"], 50)
        summary = format_eval_summary(report)
        self.assertIn("Precision=1.000", summary)

    def test_passive_only_scan_still_finds_header_issues(self):
        server = make_server("127.0.0.1", 0)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            result = run_scan(build_lab_policy(base), recipe={}, active=False)
            classes = {f.bug_class for f in result.findings}
            self.assertIn("misconfig.missing_header", classes)
            self.assertIn("misconfig.server_banner", classes)
            # no active-only findings in passive mode
            self.assertNotIn("injection.sql", classes)
            self.assertNotIn("business_logic.price_tampering", classes)
        finally:
            server.shutdown()
            server.server_close()

    def test_recipe_tokens_are_generated(self):
        recipe = build_lab_recipe()
        self.assertEqual(len(recipe["jwt"]["tokens"]), 3)
        self.assertNotIn("__JWT_", json.dumps(recipe))


if __name__ == "__main__":
    unittest.main()
