import json
import tempfile
import unittest
from pathlib import Path

from ombh.models import Finding
from ombh.reporting.report import render_hackerone, render_json, render_markdown, render_sarif, severity_counts, write_report
from ombh.store import FindingsStore


def findings():
    return [
        Finding(
            title="Price tampering accepted",
            bug_class="business_logic.price_tampering",
            severity="critical",
            url="https://shop.test/api/checkout",
            method="POST",
            parameter="price",
            description="price=0 accepted",
            impact="free orders",
            remediation="server-side pricing",
            cwe="CWE-472",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
            evidence=[{"request": {"method": "POST", "url": "https://shop.test/api/checkout", "headers": {"Authorization": "Bearer secret-token-value"}}, "response": {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"total":0}'}, "notes": "variant zero"}],
            ai_review={"is_true_positive": True, "confidence": "high", "severity": "critical", "reason": "accepted zero", "reproduction_steps": ["send price 0", "checkout"], "remediation": "fix", "model": "openai:gpt-4o-mini"},
        ),
        Finding(title="Missing CSP", bug_class="misconfig.missing_header", severity="medium", url="https://shop.test/", parameter="content-security-policy", description="no csp"),
        Finding(title="Server banner", bug_class="misconfig.server_banner", severity="info", url="https://shop.test/", parameter="Server"),
    ]


class ReportingTests(unittest.TestCase):
    def test_severity_counts(self):
        self.assertEqual(severity_counts(findings()), {"info": 1, "low": 0, "medium": 1, "high": 0, "critical": 1})

    def test_markdown_report(self):
        md = render_markdown(findings(), engagement="shop-bounty", stats={"requests_made": 42, "pages_crawled": 3, "endpoints_found": 5, "elapsed_ms": 1500}, scope_note="program scope", target="https://shop.test")
        self.assertIn("# Bug Bounty Report — shop-bounty", md)
        self.assertIn("| CRITICAL | 1 |", md)
        self.assertIn("Price tampering accepted", md)
        self.assertIn("```http", md)
        self.assertIn("variant zero", md)
        self.assertIn("AI Triage Review", md)
        self.assertIn("server-side pricing", md)
        self.assertIn("Requests sent: 42", md)
        self.assertNotIn("secret-token-value", md)  # Authorization redacted by evidence capture

    def test_json_report(self):
        payload = json.loads(render_json(findings(), engagement="shop"))
        self.assertEqual(payload["engagement"], "shop")
        self.assertEqual(payload["summary"]["critical"], 1)
        self.assertEqual(len(payload["findings"]), 3)
        self.assertEqual(payload["findings"][0]["bug_class"], "business_logic.price_tampering")

    def test_sarif_report(self):
        sarif = json.loads(render_sarif(findings()))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "OmniBugHunter")
        self.assertEqual(len(run["results"]), 3)
        levels = {r["ruleId"]: r["level"] for r in run["results"]}
        self.assertEqual(levels["business_logic.price_tampering"], "error")
        self.assertEqual(levels["misconfig.missing_header"], "warning")
        self.assertEqual(levels["misconfig.server_banner"], "note")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 3)

    def test_hackerone_submission(self):
        h1 = render_hackerone(findings()[0])
        self.assertIn("## Price tampering accepted", h1)
        self.assertIn("### Steps To Reproduce", h1)
        self.assertIn("1. send price 0", h1)
        self.assertIn("### Supporting Material / References", h1)
        self.assertIn("### Request 1", h1)
        self.assertIn("HTTP 200", h1)
        self.assertNotIn("secret-token-value", h1)

    def test_write_report_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            for fmt, suffix in [("md", ".md"), ("json", ".json"), ("sarif", ".sarif")]:
                p = write_report(findings(), Path(tmp) / f"r{suffix}", fmt=fmt, engagement="x")
                self.assertTrue(p.exists())
                self.assertGreater(p.stat().st_size, 50)

    def test_store_dedupe_and_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.json"
            store = FindingsStore(path)
            a = findings()[1]
            self.assertTrue(store.add(a))
            self.assertFalse(store.add(a))
            better = Finding(title=a.title, bug_class=a.bug_class, severity=a.severity, url=a.url, parameter=a.parameter, confidence="confirmed")
            a.confidence = "likely"
            store2 = FindingsStore()
            store2.add(a)
            self.assertTrue(store2.add(better))  # confirmed replaces likely
            self.assertEqual(store2.all()[0].confidence, "confirmed")
            store.save()
            reloaded = FindingsStore(path)
            self.assertEqual(len(reloaded), 1)
            self.assertEqual(reloaded.all()[0].id, a.id)


if __name__ == "__main__":
    unittest.main()
