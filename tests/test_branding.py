"""Every report a user can hand to somebody else names the tool and its maker."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from ombh import branding
from ombh.cli import main
from ombh.loadtest import LoadResult
from ombh.models import Finding
from ombh.store import FindingsStore

BRAND = "OmniBugHunter by PROxZONE"


def finding(title):
    return Finding(title=title, bug_class="injection.sql", severity="high", url=f"https://shop.test/{title}", parameter="q", cwe="CWE-89")


class BrandingTests(unittest.TestCase):
    def _reports(self, findings):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "findings.json"
            store = FindingsStore(source)
            store.extend(findings)
            store.save()
            out = {"saved findings": source.read_text(encoding="utf-8")}
            formats = ["md", "html", "json", "sarif", "vdp"] + (["h1"] if len(findings) == 1 else [])
            for fmt in formats:
                target = Path(tmp) / f"out.{fmt}"
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(["report", "--findings", str(source), "--format", fmt, "--out", str(target)]), 0)
                out[fmt] = target.read_text(encoding="utf-8")
            self.assertEqual(len(FindingsStore(source).all()), len(findings))
            return out

    def test_every_format_is_branded_with_none_one_or_more_findings(self):
        for findings in ([], [finding("a")], [finding("a"), finding("b")]):
            for fmt, text in self._reports(findings).items():
                with self.subTest(format=fmt, findings=len(findings)):
                    self.assertIn(BRAND, text)
                    self.assertIn(branding.URL, text)

    def test_each_finding_is_branded(self):
        reports = self._reports([finding("a"), finding("b")])
        self.assertEqual(reports["md"].count(f"- **Tested with:** {BRAND}"), 2)
        self.assertEqual(reports["vdp"].count(f"- **Tested with:** {BRAND}"), 2)
        self.assertEqual(reports["html"].count(f"<dt>Tested with</dt><dd>{BRAND}</dd>"), 2)
        results = json.loads(reports["sarif"])["runs"][0]["results"]
        self.assertEqual([r["properties"]["testedWith"] for r in results], [BRAND, BRAND])

    def test_html_logo_loads_nothing(self):
        page = self._reports([])["html"]
        self.assertIn("<svg", page)
        self.assertNotRegex(page, r"<(?:img|link|iframe)\b|<script[^>]+src=")

    def test_load_report(self):
        result = LoadResult(url="https://shop.test/", method="GET")
        self.assertIn(BRAND, result.to_markdown())
        self.assertEqual(result.to_dict()["tested_with"], BRAND)


if __name__ == "__main__":
    unittest.main()
