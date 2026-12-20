import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from ombh import payloads
from ombh.cli import main


class PayloadLibraryTests(unittest.TestCase):
    def test_bundled_categories_are_populated(self):
        categories = payloads.list_categories(external_dir="/nonexistent")
        keys = {c.key for c in categories}
        for expected in (
            "sqli.error", "sqli.time", "sqli.auth_bypass", "xss", "ssti", "cmdi",
            "path_traversal", "ldap", "nosql", "crlf", "open_redirect", "ssrf",
            "jwt.weak_secrets", "cors.origins",
            "ssti.python", "ssti.php", "ssti.ruby", "ssti.asp", "ssti.java", "ssti.js",
            "ssti.go", "ssti.perl",
            "xslt", "php.type_juggling",
            "deserialization.php", "deserialization.python", "deserialization.ruby",
            "deserialization.java", "deserialization.dotnet", "deserialization.node",
        ):
            self.assertIn(expected, keys)
        for cat in categories:
            self.assertTrue(cat.payloads, cat.key)
            self.assertIn("https://github.com/swisskyrepo/PayloadsAllTheThings", payloads.PATR_URL)

    def test_get_payloads_and_limit(self):
        self.assertEqual(payloads.get_payloads("ssti", limit=1, external_dir="/nonexistent"), ["{{7*7}}"])
        limited = payloads.get_payloads("ldap", limit=3, external_dir="/nonexistent")
        self.assertEqual(len(limited), 3)
        with self.assertRaises(KeyError):
            payloads.get_payloads("does-not-exist")

    def test_search(self):
        hits = payloads.search("sleep", external_dir="/nonexistent")
        self.assertIn("cmdi", hits)
        self.assertTrue(any("sleep" in p for p in hits["cmdi"]))
        self.assertEqual(payloads.search("zzz-no-match-zzz", external_dir="/nonexistent"), {})

    def test_external_corpus_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for marker in payloads.PATR_MARKERS:
                (root / marker).mkdir()
            target = root / "SQL Injection" / "Intruder"
            target.mkdir(parents=True)
            (target / "Generic_ErrorBased.txt").write_text("' OR 9=9-- -\n' OR 8=8-- -\n\n' OR 9=9-- -\n", encoding="utf-8")
            self.assertTrue(payloads.is_patr_root(root))
            self.assertFalse(payloads.is_patr_root(root / "missing"))
            loaded = payloads.load_external_payloads(root)
            self.assertEqual(loaded["sqli.error"], ["' OR 9=9-- -", "' OR 8=8-- -"])
            merged = payloads.get_payloads("sqli.error", external_dir=root)
            self.assertIn("' OR 9=9-- -", merged)
            stats = payloads.corpus_stats(external_dir=root)
            self.assertEqual(stats["sqli.error"]["external"], 2)
            self.assertEqual(stats["sqli.error"]["total"], stats["sqli.error"]["bundled"] + 2)

    def test_unknown_external_dir_is_ignored(self):
        self.assertEqual(payloads.load_external_payloads("/nonexistent-path"), {})
        self.assertEqual(payloads.get_payloads("ssti", external_dir="/nonexistent-path")[0], "{{7*7}}")


class PayloadsCliTests(unittest.TestCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_list_category_and_json(self):
        code, out, _ = self.run_cli("payloads", "--category", "ssti", "--limit", "2")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip().splitlines(), ["{{7*7}}", "${7*7}"])
        code, out, _ = self.run_cli("payloads", "--category", "ldap", "--limit", "2", "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["category"], "ldap")
        self.assertEqual(data["count"], 2)

    def test_search_and_stats(self):
        code, out, _ = self.run_cli("payloads", "--search", "alert(1)")
        self.assertEqual(code, 0)
        self.assertIn("xss", out)
        code, out, _ = self.run_cli("payloads", "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertGreater(sum(c["total"] for c in data["categories"].values()), 100)

    def test_invalid_source_and_category(self):
        code, _, err = self.run_cli("payloads", "--source", "/nonexistent")
        self.assertEqual(code, 2)
        self.assertIn("not a PayloadsAllTheThings checkout", err)
        code, _, err = self.run_cli("payloads", "--category", "nope")
        self.assertEqual(code, 2)
        self.assertIn("unknown payload category", err)


if __name__ == "__main__":
    unittest.main()
