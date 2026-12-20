import unittest

from ombh.models import Finding, cvss31_score, redact_headers, redact_text, severity_from_score


class ModelTests(unittest.TestCase):
    def test_cvss_known_scores(self):
        self.assertEqual(cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")[0], 9.8)
        self.assertEqual(cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")[0], 6.1)
        self.assertEqual(cvss31_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N")[0], 7.1)
        self.assertEqual(cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")[0], 0.0)
        self.assertEqual(cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")[0], 10.0)
        with self.assertRaises(ValueError):
            cvss31_score("CVSS:3.1/AV:N/BROKEN")

    def test_finding_derives_score_and_severity(self):
        f = Finding(
            title="SQLi",
            bug_class="injection.sql",
            severity="info",
            url="https://x.test/search",
            parameter="q",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )
        self.assertEqual(f.cvss_score, 9.8)
        self.assertEqual(f.severity, "critical")

    def test_finding_id_is_stable(self):
        a = Finding(title="A", bug_class="x.y", severity="low", url="https://x.test/a", parameter="p")
        b = Finding(title="Different title", bug_class="x.y", severity="high", url="https://x.test/a", parameter="p")
        c = Finding(title="A", bug_class="x.y", severity="low", url="https://x.test/b", parameter="p")
        self.assertEqual(a.id, b.id)
        self.assertNotEqual(a.id, c.id)
        round_trip = Finding.from_dict(a.to_dict())
        self.assertEqual(round_trip.id, a.id)

    def test_redaction(self):
        h = redact_headers({"Authorization": "Bearer abcdefgh12345678", "Cookie": "sessionid=secret", "X-Session": "tok", "Accept": "*/*"})
        self.assertEqual(h["Authorization"], "<redacted>")
        self.assertEqual(h["Cookie"], "<redacted>")
        self.assertEqual(h["Accept"], "*/*")
        text = redact_text("contact alice@example.test with Bearer abcdefgh12345678")
        self.assertNotIn("alice@example.test", text)
        self.assertNotIn("abcdefgh12345678", text)

    def test_severity_bands(self):
        self.assertEqual(severity_from_score(9.0).value, "critical")
        self.assertEqual(severity_from_score(7.0).value, "high")
        self.assertEqual(severity_from_score(4.0).value, "medium")
        self.assertEqual(severity_from_score(0.1).value, "low")
        self.assertEqual(severity_from_score(0.0).value, "info")


if __name__ == "__main__":
    unittest.main()
