import csv
import gzip
import io
import json
import os
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from ombh import bugs, cli
from ombh.code.packages import check_packages, read_packages
from ombh.code.scan import scan_code
from ombh.intel import advisories
from ombh.intel.advisories import Advisories, update
from ombh.intel.versions import compare

NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT00:00:00Z")
OLD = (datetime.now(timezone.utc) - timedelta(days=400)).strftime("%Y-%m-%dT00:00:00Z")


def record(ident, ecosystem, name, events=None, versions=(), severity="HIGH", modified=NOW, **more):
    item = {"package": {"ecosystem": ecosystem, "name": name}, "versions": list(versions)}
    if events is not None:
        item["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
    return {"id": ident, "modified": modified, "summary": f"problem {ident}", "affected": [item], "database_specific": {"severity": severity, "cwe_ids": ["CWE-79"]}, **more}


def archive(records) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as bundle:
        for r in records:
            bundle.writestr(f"{r['id']}.json", json.dumps(r))
        bundle.writestr("broken.json", "{")
    return out.getvalue()


def nvd_entry(cve, score, matches):
    return {"cve": {
        "id": cve, "published": NOW, "descriptions": [{"lang": "en", "value": f"text of {cve}"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]},
        "weaknesses": [{"description": [{"value": "CWE-787"}]}], "configurations": [{"nodes": [{"cpeMatch": matches}]}],
    }}


RECORDS = {
    "PyPI": [
        record("GHSA-aaaa", "PyPI", "Good_Lib", [{"introduced": "1.0"}, {"fixed": "1.5"}], severity="CRITICAL", aliases=["CVE-2099-0001"]),
        record("PYSEC-1", "PyPI", "good-lib", [{"introduced": "0"}, {"fixed": "1.6"}], severity="", aliases=["CVE-2099-0001"]),
        record("GHSA-bbbb", "PyPI", "good-lib", versions=["1.4", "1.4.1"], severity="LOW", aliases=["CVE-2099-0002"]),
        record("GHSA-gone", "PyPI", "good-lib", [{"introduced": "0"}], withdrawn=NOW),
        record("GHSA-last", "PyPI", "other", [{"introduced": "0"}, {"last_affected": "2.0"}]),
        record("MAL-1", "PyPI", "reqeusts", [{"introduced": "0"}]),
        record("GHSA-npm", "npm", "good-lib", [{"introduced": "0"}]),
    ],
    "Debian": [
        record("DEBIAN-CVE-2099-7", "Debian:12", "demo", [{"introduced": "0"}, {"fixed": "1.2-3+deb12u2"}], severity="", upstream=["CVE-2099-7777"]),
        record("DSA-1-1", "Debian:12", "demo", [{"introduced": "0"}, {"fixed": "1.2-3+deb12u2"}], severity="", upstream=["CVE-2099-7777", "CVE-2099-7778"]),
        record("DEBIAN-CVE-2099-8", "Debian:12", "demo", [{"introduced": "0"}, {"fixed": "1.2-3+deb12u2"}], severity="", upstream=["CVE-2099-7778"]),
        record("DEBIAN-CVE-2099-9", "Debian:11", "demo", [{"introduced": "0"}], severity=""),
    ],
}


def download(url, target):
    if "nvd" in url:
        entries = [
            nvd_entry("CVE-2099-1111", 9.8, [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:server:*:*:*:*:*:*:*:*", "versionStartIncluding": "2.0", "versionEndExcluding": "2.4"}]),
            nvd_entry("CVE-2099-2222", 5.0, [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:server:2.1:*:*:*:*:*:*:*"}]),
            nvd_entry("CVE-2099-3333", 9.1, [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:server:2.1:*:*:*:*:*:*:*"}, {"vulnerable": False, "criteria": "cpe:2.3:o:acme:os:*:*:*:*:*:*:*:*"}]),
        ]
        target.write_bytes(gzip.compress(json.dumps({"vulnerabilities": entries}).encode()))
        return
    name = url.split(".com/")[1].split("/")[0].replace("%20", " ")
    target.write_bytes(archive(RECORDS[name]))


class VersionTests(unittest.TestCase):
    def test_order(self):
        for ecosystem, ordered in {
            "PyPI": ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.10", "2!0.1"],
            "npm": ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.9.9", "1.10.0"],
            "Go": ["0.0.0-20200101000000-abcdef", "0.0.1", "1.2.3-0.20200101000000-abcdef", "1.2.3"],
            "Maven": ["2.0-alpha1", "2.0-beta9", "2.0-rc1", "2.0-SNAPSHOT", "2.0"][0:3] + ["2.0", "2.0.1", "2.14.1", "2.15.0"],
            "Debian:12": ["1.0~rc1-1", "1.0-1", "1.0-1+deb12u1", "1.0-1+deb12u10", "1.0-2", "1.10-1", "1:0.1-1"],
            "Ubuntu:24.04:LTS": ["5.6.1-1", "5.6.1+really5.4.5-1", "5.6.2-1"],
            "Alpine:v3.20": ["1.2_rc1-r0", "1.2-r0", "1.2-r2", "1.2-r10", "1.2.1-r0"],
        }.items():
            for a, b in zip(ordered, ordered[1:]):
                self.assertEqual((compare(a, b, ecosystem), compare(b, a, ecosystem), compare(a, a, ecosystem)), (-1, 1, 0), (ecosystem, a, b))
        self.assertEqual(compare("1.0", "1.0.0", "PyPI"), 0)
        self.assertEqual(compare("1.0.Final", "1.0", "Maven"), 0)
        self.assertEqual(compare("v1.2.3", "1.2.3", "Go"), 0)


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        patch = mock.patch.dict(os.environ, {"OMBH_DATA": folder.name})
        patch.start()
        self.addCleanup(patch.stop)

    def _fill(self, *names, years=()):
        return update(names, years, download=download, least=1)

    def test_matching(self):
        self.assertEqual(self._fill("PyPI"), {"PyPI": 5})
        with Advisories() as data:
            hits = data.check("PyPI", "good.lib", "1.4")
            self.assertEqual([(h.cve, h.severity, h.fixed) for h in hits], [("CVE-2099-0001", "critical", "1.6"), ("CVE-2099-0002", "low", "")])
            self.assertEqual([h.cve for h in data.check("PyPI", "good-lib", "1.5")], ["CVE-2099-0001"])
            self.assertEqual(data.check("PyPI", "good-lib", "1.6"), [])
            self.assertEqual(len(data.check("PyPI", "other", "2.0")), 1)
            self.assertEqual(data.check("PyPI", "other", "2.0.1"), [])
            self.assertTrue(data.check("PyPI", "reqeusts", "9.9")[0].malicious)
            self.assertEqual(data.check("npm", "good-lib", "1.0"), [])
            self.assertEqual(data.search("CVE-2099-0001")[0]["id"], "GHSA-aaaa")

    def test_a_linux_release_uses_the_file_of_the_whole_distribution(self):
        seen = []
        update(["Debian:12"], download=lambda url, target: (seen.append(url), download(url, target)), least=1)
        self.assertIn("/Debian/all.zip", seen[0])
        with Advisories() as data:
            self.assertEqual([h.id for h in data.check("Debian:12", "demo", "1.2-3+deb12u1")], ["DEBIAN-CVE-2099-7", "DEBIAN-CVE-2099-8"], "the bulletin about both CVEs is not listed again")
            self.assertEqual(data.check("Debian:12", "demo", "1.2-3+deb12u2"), [])
            self.assertFalse(data.covers("Debian:11"))

    def test_bad_downloads_change_nothing(self):
        self._fill("PyPI")
        with mock.patch.dict(RECORDS, {"PyPI": [{**r, "modified": OLD} for r in RECORDS["PyPI"]]}), self.assertRaisesRegex(ValueError, "looks abandoned"):
            self._fill("PyPI")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            update(["PyPI"], download=download, least=1000)
        with self.assertRaisesRegex(ValueError, "damaged"):
            update(["PyPI"], download=lambda _, target: target.write_bytes(b"<html>error</html>"))
        with Advisories() as data:
            self.assertEqual(len(data.check("PyPI", "good-lib", "1.4")), 2)

    def test_updating_twice_does_not_double(self):
        self._fill("PyPI", years=[2099])
        self._fill("PyPI", years=[2099])
        with Advisories() as data:
            self.assertEqual(data.db.execute("SELECT count(*), count(DISTINCT id) FROM bugs").fetchone(), (7, 7))
            self.assertEqual(data.db.execute("SELECT count(*) FROM affected").fetchone(), (7,))

    def test_nvd_details(self):
        def rows(*criteria, metrics=None, minimum=9.0, **limits):
            entry = nvd_entry("CVE-2099-4444", 9.8, [{"vulnerable": True, "criteria": f"cpe:2.3:a:{c}", **limits} for c in criteria])
            if metrics is not None:
                entry["cve"]["metrics"] = {name: [{"cvssData": {"baseScore": score}} for score in scores] for name, scores in metrics.items()}
            found = advisories.read_nvd(entry, minimum)
            return found and [(r.package, r.versions) for r in found[1]]

        rest = ":*" * 6
        self.assertEqual(rows(f"acme:web:10.0.0:milestone1{rest}", f"acme:web:10.0.0:rc2{rest}"), [("acme:web", "|10.0.0-milestone1|"), ("acme:web", "|10.0.0-rc2|")])
        self.assertEqual(rows(f"acme:ssh:9.8:p1{rest}"), [("acme:ssh", "|9.8|9.8p1|")])
        self.assertEqual(rows(f"acme:web:*:*{rest}", f"acme:web:-:*{rest}"), [])  # no word about versions
        self.assertEqual(rows(f"acme\\:x:we\\!b:1.0:*{rest}"), [("acme:x:we!b", "|1.0|")])
        # The highest score of the newer kinds counts, the old kind only alone. Other entries in "metrics" are no scores.
        one = f"acme:web:1.0:*{rest}"
        self.assertTrue(rows(one, metrics={"cvssMetricV40": [8.7], "cvssMetricV31": [7.5, 9.8]}))
        self.assertIsNone(rows(one, metrics={"cvssMetricV31": [7.5], "cvssMetricV2": [10.0]}))
        self.assertTrue(rows(one, metrics={"cvssMetricV2": [10.0]}))
        self.assertIsNone(rows(one, metrics={}))

    def test_jenkins_has_two_version_lines(self):
        entry = nvd_entry("CVE-2099-5555", 9.8, [
            {"vulnerable": True, "criteria": "cpe:2.3:a:jenkins:jenkins:*:*:*:*:lts:*:*:*", "versionEndExcluding": "2.303.3"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:jenkins:jenkins:*:*:*:*:-:*:*:*", "versionEndExcluding": "2.319"},
        ])

        def download(url, target):
            target.write_bytes(gzip.compress(json.dumps({"vulnerabilities": [entry]}).encode()))

        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "a.sqlite3"
            update((), [2099], file=file, download=download)
            with Advisories(file) as data:
                self.assertEqual([len(data.check("cpe", "jenkins:jenkins", v)) for v in ("2.303.2", "2.303.3", "2.314", "2.319")], [1, 0, 1, 0])

    def test_nvd(self):
        self.assertEqual(self._fill(years=[2099]), {"NVD 2099": 2})
        with Advisories() as data:
            self.assertEqual([h.id for h in data.check("cpe", "acme:server", "2.1")], ["CVE-2099-1111", "CVE-2099-3333"])
            self.assertEqual([h.id for h in data.check("cpe", "acme:server", "2.3.9")], ["CVE-2099-1111"])
            self.assertEqual(data.check("cpe", "acme:server", "2.4"), [])

    def test_code_scan_uses_the_database(self):
        self._fill("PyPI")
        project = self.folder / "project"
        project.mkdir()
        (project / "requirements.txt").write_text("# list\ngood-lib==1.4\nreqeusts==2.0\nother>=1\n")
        result = scan_code(project)
        found = {f.parameter: f for f in result.findings if f.method == "PACKAGE"}
        self.assertEqual(set(found), {"PyPI:good-lib@1.4", "PyPI:reqeusts@2.0"})
        self.assertEqual((found["PyPI:good-lib@1.4"].url, found["PyPI:good-lib@1.4"].severity), ("requirements.txt#L2", "critical"))
        self.assertEqual(found["PyPI:reqeusts@2.0"].bug_class, "supply_chain.malicious_package")
        self.assertTrue(any("downloaded" in n for n in result.notes()))

    def test_bundled_copy(self):
        with Advisories() as data:
            status = data.status()
            self.assertGreater(status["bundled"]["critical_advisories"], 4000)
            log4j = data.check("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")
            self.assertIn("CVE-2021-44228", [h.cve for h in log4j])
            self.assertEqual(data.check("Maven", "org.apache.logging.log4j:log4j-core", "99.0"), [])
            self.assertTrue(data.search("log4j"))

    def test_command(self):
        out = io.StringIO()
        with mock.patch.object(advisories, "fetch", download), redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["intel", "update", "--nvd", "nonsense"]), 1)
            self.assertEqual(cli.main(["bugs", "package", "npm", "minimist", "1.2.0"]), 0)
            self.assertEqual(cli.main(["bugs", "package", "npm"]), 2)
        self.assertIn("CVE-2021-44906", out.getvalue())


class PackageFileTests(unittest.TestCase):
    CASES = {
        "requirements.txt": ("flask==2.0.1  # web\nDjango [argon2] == 3.2 ; python_version > '3'\nrequests>=2\n", {("PyPI", "flask", "2.0.1")}),
        "poetry.lock": ('[[package]]\nname = "flask"\nversion = "2.0.1"\ndescription = "x"\n', {("PyPI", "flask", "2.0.1")}),
        "Pipfile.lock": ('{"default": {"flask": {"version": "==2.0.1"}}, "develop": {}}', {("PyPI", "flask", "2.0.1")}),
        "package-lock.json": ('{"packages": {"": {"version": "1.0.0"}, "node_modules/a": {"version": "1.2.3"}, "node_modules/a/node_modules/@b/c": {"version": "2.0.0"}, "node_modules/own": {"link": true}}}', {("npm", "a", "1.2.3"), ("npm", "@b/c", "2.0.0")}),
        "sub/npm-shrinkwrap.json": ('{"dependencies": {"a": {"version": "1.2.3", "dependencies": {"b": {"version": "2.0.0"}}}}}', {("npm", "a", "1.2.3"), ("npm", "b", "2.0.0")}),
        "package.json": ('{"dependencies": {"a": "1.2.3", "b": "^2.0.0"}}', {("npm", "a", "1.2.3")}),
        "yarn.lock": ('"@b/c@^2.0.0", "@b/c@^2.1.0":\n  version "2.1.0"\n  resolved "x"\n\na@^1.2.0:\n  version "1.2.3"\n', {("npm", "@b/c", "2.1.0"), ("npm", "a", "1.2.3")}),
        "pnpm-lock.yaml": ("packages:\n\n  '@b/c@2.1.0':\n    resolution: {}\n\n  /a@1.2.3(react@18.0.0):\n    dev: true\n", {("npm", "@b/c", "2.1.0"), ("npm", "a", "1.2.3")}),
        "go.mod": ("module x\n\ngo 1.21\n\nrequire (\n\tgithub.com/a/b v1.2.3 // indirect\n\tgopkg.in/yaml.v2 v2.2.1+incompatible\n)\nreplace github.com/a/b v1.2.3 => ../b\n", {("Go", "github.com/a/b", "1.2.3"), ("Go", "gopkg.in/yaml.v2", "2.2.1")}),
        "pom.xml": ("<project><properties><v.log>2.14.1</v.log></properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v.log}</version></dependency><dependency><groupId>g</groupId><artifactId>b</artifactId></dependency></dependencies></project>", {("Maven", "g:a", "2.14.1")}),
        "build.gradle.kts": ('dependencies {\n  implementation("g:a:2.14.1")\n  implementation("g:b:$v")\n}\n', {("Maven", "g:a", "2.14.1")}),
        "Gemfile.lock": ("GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (6.0.0)\n      rack (~> 2.0)\n    nokogiri (1.13.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n", {("RubyGems", "rails", "6.0.0"), ("RubyGems", "nokogiri", "1.13.0")}),
        "Cargo.lock": ('[[package]]\nname = "own"\nversion = "0.1.0"\n\n[[package]]\nname = "time"\nversion = "0.1.42"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n', {("crates.io", "time", "0.1.42")}),
        "composer.lock": ('{"packages": [{"name": "a/b", "version": "v1.2.3"}], "packages-dev": [{"name": "c/d", "version": "dev-main"}]}', {("Packagist", "a/b", "1.2.3")}),
        "packages.lock.json": ('{"dependencies": {"net8.0": {"A.B": {"resolved": "1.2.3"}}}}', {("NuGet", "A.B", "1.2.3")}),
        "web.csproj": ('<Project><ItemGroup><PackageReference Include="A.B" Version="1.2.3" /></ItemGroup></Project>', {("NuGet", "A.B", "1.2.3")}),
        ".github/workflows/ci.yml": ("jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4.1.1\n      - uses: a/b/sub@0123456789012345678901234567890123456789 # v2.0.0\n      - uses: c/d@main\n", {("GitHub Actions", "actions/checkout", "4.1.1"), ("GitHub Actions", "a/b", "2.0.0")}),
    }

    def test_every_format(self):
        for path, (text, expected) in self.CASES.items():
            with self.subTest(path):
                found = {(p.ecosystem, p.name, p.version) for p in read_packages(path, text)}
                self.assertEqual(found - {("PyPI", "Django", "3.2")}, expected)

    def test_other_files_and_broken_files(self):
        self.assertEqual(read_packages("notes.txt", "flask==2.0.1"), [])
        self.assertEqual(read_packages("package-lock.json", "{broken"), [])
        self.assertEqual(read_packages("composer.lock", "[]"), [])

    def test_the_line_is_named(self):
        packages = read_packages("requirements.txt", "a==1.0\n\nlog==2.0\n")
        self.assertEqual([p.line for p in packages], [1, 3])
        with Advisories(Path("/nonexistent")) as data:
            self.assertEqual(check_packages(packages, data), [])


class CatalogueTests(unittest.TestCase):
    def test_everything_it_names_exists(self):
        from ombh.code.files import __file__ as files
        from ombh.code.flows import KINDS as FLOWS
        from ombh.code.native import KINDS as MEMORY
        from ombh.code.rules import RULES
        from ombh.scanner.base import check_catalog

        checks = {row["name"] for row in check_catalog()}
        issues = Path(files).read_text(encoding="utf-8")
        rules = {r.id for r in RULES} | set(MEMORY) | {f"flow-{k}" for k in FLOWS} | {"packages", "secret", "slow-regex", "lock-order"}
        entries = bugs.entries()
        self.assertEqual(len({(e["kind"], e["id"]) for e in entries}), len(entries))
        for entry in entries:
            with self.subTest(entry["name"]):
                self.assertIn(entry["sure"], bugs.catalogue()["sure"])
                self.assertRegex(entry["cwe"], r"^CWE-\d+$")
                self.assertEqual(bool(entry["found_by"]), entry["sure"] != "no")
                self.assertTrue(entry["note"] or entry["sure"] != "no", "the note must say what to do")
                for cve in entry["cve"]:
                    self.assertRegex(cve, r"^CVE-\d{4}-\d{4,}$")
                for item in entry["found_by"]:
                    kind, _, name = item.partition(":")
                    self.assertTrue(item == "host" or kind == "scan" and name in checks or kind == "code" and (name in rules or f'"{name}"' in issues), item)

    def test_matrix_and_comparing_a_list(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "m.csv"
            count = bugs.write_csv(path)
            self.assertGreater(count, 1100)
            result = bugs.compare_csv(path)
            self.assertEqual((result["rows"], result["unknown"]), (count, []))
            with path.open("w", newline="") as handle:
                csv.writer(handle).writerows([["Bug_Name", "Standard_Ref"], ["Dirty Pipe", "CVE-2022-0847"], ["Something Else", ""], ["WebApp_SQLi_Union", "SQL Injection"]])
            result = bugs.compare_csv(path)
            self.assertEqual((sum(result["found"].values()), result["unknown"]), (2, ["Something Else"]))

    def test_commands(self):
        for args, expected in ((["bugs", "show", "Heartbleed"], "tls_attacks"), (["bugs", "list", "--sure", "no"], "Rowhammer"), (["bugs", "coverage"], "bug classes")):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(args), 0)
            self.assertIn(expected, out.getvalue())


if __name__ == "__main__":
    unittest.main()
