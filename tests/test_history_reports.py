"""Scan history, comparison, standards mapping, HTML and disclosure reports, imports and the new commands."""

import contextlib
import io
import json
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ombh import compliance, intel
from ombh.cli import main
from ombh.history import History, compare
from ombh.models import Finding
from ombh.nuclei_import import ImportProblem, convert, import_folder
from ombh.reporting.html import render_html
from ombh.reporting.report import render_vdp, write_report
from ombh.scanner.base import check_catalog
from ombh.scanner.signatures import bundled
from ombh.store import FindingsStore


def finding(title="SQL injection in q", bug_class="injection.sql", severity="critical", check="sqli", url="https://shop.test/search", **more):
    return Finding(title=title, bug_class=bug_class, severity=severity, url=url, parameter="q", check=check, cwe="CWE-89", confidence="confirmed", **more)


STATS = {"engagement": "shop", "target": "https://shop.test", "active": True, "checks_run": ["sqli", "headers"], "finished": True}


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(args))
        except SystemExit as exc:
            code = exc.code
    return code or 0, out.getvalue(), err.getvalue()


class HistoryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.book = History(self.folder / "h.sqlite3")

    def test_scans_come_back_unchanged(self):
        number = self.book.add(STATS, [finding(evidence=[{"notes": "proof"}])])
        self.assertEqual([f.to_dict() for f in self.book.findings(number)][0]["evidence"], [{"notes": "proof"}])
        self.assertEqual(self.book.scans()[0]["severity"]["critical"], 1)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE((self.folder / "h.sqlite3").stat().st_mode), 0o600)
        self.book.remove(number)
        self.assertEqual(self.book.scans(), [])
        with self.assertRaises(KeyError):
            self.book.remove(number)

    def test_gone_needs_a_new_test(self):
        header = finding("Missing header", "misconfig.header", "low", "headers")
        old, both = finding(), header
        result = compare([old, both], [both], {**STATS, "checks_run": ["headers"]})
        self.assertEqual((len(result["gone"]), len(result["not_retested"]), len(result["open"])), (0, 1, 1))
        result = compare([old, both], [both], STATS)
        self.assertEqual((len(result["gone"]), len(result["not_retested"])), (1, 0))
        result = compare([old], [], {**STATS, "finished": False})
        self.assertEqual(len(result["not_retested"]), 1)

    def test_diff_command(self):
        db = str(self.folder / "h.sqlite3")
        code, _, err = run("diff", "--db", db)
        self.assertEqual(code, 2, err)
        self.book.add(STATS, [])
        self.book.add(STATS, [finding()])
        code, out, _ = run("diff", "--db", db, "--fail-on-new")
        self.assertEqual(code, 1)
        self.assertIn("NEW (1)", out)
        self.assertEqual(run("diff", "--db", db)[0], 0)
        code, out, _ = run("history", "--db", db, "--json")
        self.assertEqual((code, len(json.loads(out))), (0, 2))


class StandardsTests(unittest.TestCase):
    def test_every_check_has_a_category(self):
        for row in check_catalog():
            refs = compliance.references(row["bug_class"])
            self.assertRegex(refs["owasp"], r"^A\d\d:2025 ")
            self.assertTrue(refs["nist"])

    def test_kinds_of_the_new_scanners_have_their_own_rule(self):
        areas = {name.split(".")[0] for name in compliance._RULES}
        for folder in ("code", "scanner"):
            for path in (Path(compliance.__file__).parent / folder).glob("*.py"):
                for name in re.findall(r'(?:bug_class=|bug_class = )"([a-z_]+)\.', path.read_text(encoding="utf-8")):
                    with self.subTest(file=path.name, area=name):
                        self.assertIn(name, areas | {"process"})
        for name in compliance._RULES:
            self.assertTrue(compliance.references(name)["nist"], name)

    def test_known_places(self):
        self.assertTrue(compliance.references("injection.sql")["owasp"].startswith("A05"))
        self.assertTrue(compliance.references("access_control.idor")["owasp_api"].startswith("API1"))
        self.assertIn("kev", compliance.references(finding(tags=["known-exploited"])))


class ReportTests(unittest.TestCase):
    EVIL = '"><script>alert(1)</script>'

    def test_html_never_runs_text_from_the_target(self):
        page = render_html([finding(title=self.EVIL, url="javascript:alert(1)", description=self.EVIL, evidence=[{"request": {"method": "GET", "url": self.EVIL}, "response": {"status": 200, "body": self.EVIL}}])], engagement=self.EVIL, stats=STATS)
        self.assertNotIn("<script>alert", page)
        self.assertNotIn('href="javascript:', page)
        self.assertRegex(page, r"script-src 'sha256-[^']+'")
        self.assertFalse(re.findall(r'(?:src|href)="https?://(?!shop\.test)[^"]*\.(?:js|css|woff2?)"', page))  # nothing is loaded from outside

    def test_html_without_findings(self):
        self.assertIn("</html>", render_html([], engagement="empty", stats=STATS))

    def test_disclosure_report_leaves_promises_to_the_reporter(self):
        text = render_vdp([finding(evidence=[{"request": {"method": "GET", "url": "https://shop.test/search?q=1"}, "response": {"status": 500}}])], program={"name": "Agency", "policy_url": "https://agency.example/vdp"})
        self.assertIn("https://agency.example/vdp", text)
        self.assertGreaterEqual(text.count("- [ ]"), 4)
        self.assertNotIn("[x]", text)

    def test_all_formats_can_be_written(self):
        with tempfile.TemporaryDirectory() as folder:
            for fmt in ("md", "json", "sarif", "html", "vdp"):
                with self.subTest(fmt):
                    self.assertGreater(write_report([finding(title="Prüfung ₹ 你好")], Path(folder) / fmt, fmt).stat().st_size, 200)


GIT = {
    "id": "git-config", "info": {"name": "Git config", "severity": "medium", "tags": "config,exposure"},
    "http": [{"method": "GET", "path": ["{{BaseURL}}/.git/config"], "matchers-condition": "and", "matchers": [{"type": "word", "words": ["[core]"]}, {"type": "status", "status": [200]}]}],
}


class ImportTests(unittest.TestCase):
    def test_simple_template(self):
        row = convert(GIT)[0]
        self.assertEqual((row["id"], row["paths"], row["class"], row["condition"], row["risk"]), ("nuclei:git-config", ["/.git/config"], "exposure.sensitive_file", "and", "active"))

    def test_unsafe_or_unsupported_templates_are_left_out(self):
        base = GIT["http"][0]
        for name, change in {
            "denial of service": {"info": {**GIT["info"], "tags": "dos"}},
            "default passwords": {"info": {**GIT["info"], "tags": "default-login"}},
            "writes data": {"http": [{**base, "method": "POST", "body": "x"}]},
            "deletes data": {"http": [{**base, "method": "DELETE"}]},
            "foreign host": {"http": [{**base, "path": ["https://example.com/"]}]},
            "raw request": {"http": [{**base, "raw": ["GET / HTTP/1.1"]}]},
            "only a status": {"http": [{**base, "matchers": [{"type": "status", "status": [200]}]}]},
            "script": {"flow": "http(1)"},
            "network": {"http": None, "tcp": [{}]},
        }.items():
            with self.subTest(name), self.assertRaises(ImportProblem):
                convert({**GIT, **change})

    def test_folder(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("needs PyYAML")
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "in"
            source.mkdir()
            (source / "a.yaml").write_text(yaml.safe_dump(GIT))
            (source / "b.yaml").write_text("{ not yaml")
            (source / "c.yaml").write_text("- 1")
            result = import_folder(source, "my pack", Path(folder) / "out")
            self.assertEqual((len(result.signatures), sum(result.skipped.values())), (1, 2))
            self.assertTrue(result.path.endswith("my-pack.json"))


class DataTests(unittest.TestCase):
    def test_signatures_are_valid(self):
        rows = bundled()
        self.assertGreaterEqual(len(rows), 200)
        self.assertEqual(len({r["id"] for r in rows}), len(rows))
        for row in rows:
            with self.subTest(row["id"]):
                self.assertTrue(row["paths"] and row["title"])
                self.assertIn(row["severity"], ("info", "low", "medium", "high", "critical"))
                for key in ("body", "any", "headers", "headers_any", "not"):
                    for pattern in row.get(key) or []:
                        re.compile(pattern)

    def test_bundled_vulnerability_data(self):
        state = intel.status()
        self.assertGreater(state["kev"]["entries"], 1000)
        self.assertGreater(state["retirejs"]["entries"], 40)
        self.assertTrue(intel.exploited("CVE-2021-41773"))
        self.assertIsNone(intel.exploited("CVE-1999-0001"))

    def test_broken_download_keeps_the_old_copy(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaises((ValueError, KeyError, AttributeError)):
            try:
                intel.update(Path(folder), download=lambda url: {"vulnerabilities": []})
            finally:
                self.assertEqual(list(Path(folder).glob("*.json")), [])


class CommandTests(unittest.TestCase):
    def test_checks_and_programs(self):
        code, out, _ = run("checks", "--json")
        self.assertEqual((code, len(json.loads(out))), (0, len(check_catalog())))
        self.assertEqual(run("programs")[0], 0)
        self.assertEqual(run("programs", "no-such-program")[0], 2)

    def test_scope_file_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            target = str(Path(folder) / "scope.json")
            self.assertEqual(run("programs", "--scope", "owner", "--out", target)[0], 0)
            self.assertNotEqual(run("programs", "--scope", "contract", "--out", target)[0], 0)
            self.assertEqual(json.loads(Path(target).read_text())["program"]["type"], "owner")
            other = Path(folder) / "eu.json"
            self.assertEqual(run("programs", "--scope", "eu-commission", "--out", str(other))[0], 1)
            self.assertFalse(other.exists())

    def test_a_scan_does_not_take_over_old_findings(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {"OMBH_DATA": folder}):
            scope, out = Path(folder) / "scope.json", Path(folder) / "f.json"
            scope.write_text(json.dumps({"engagement": "t", "authorized": True, "authorization_note": "own", "targets": ["http://127.0.0.1:9"], "allow_local": True, "max_rps": 0}))
            for extra, expected in (([], 0), (["--append"], 1)):
                store = FindingsStore()
                store.add(finding())
                store.path = out
                store.save()
                self.assertEqual(run("scan", "--scope", str(scope), "--checks", "headers", "--out", str(out), "--no-history", "--quiet", *extra)[0], 0)
                with self.subTest(extra=extra):
                    self.assertEqual([f.id for f in FindingsStore(out).all()].count(finding().id), expected)

    def test_compliance_and_templates(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {"OMBH_DATA": folder}):
            store = FindingsStore(Path(folder) / "f.json")
            store.add(finding())
            store.save()
            code, out, _ = run("compliance", "--findings", str(Path(folder) / "f.json"))
            self.assertEqual(code, 0)
            self.assertIn("A05:2025", out)
            self.assertEqual(run("templates")[0], 0)
            self.assertEqual(run("templates", "import")[0], 2)
        self.assertEqual(run("intel", "search", "tomcat")[0], 0)


if __name__ == "__main__":
    unittest.main()
