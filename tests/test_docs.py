"""The documentation must describe the code that ships."""

import gzip
import json
import re
import tempfile
import unittest
from pathlib import Path

from ombh import bugs, intel
from ombh.ai.providers import list_providers
from ombh.gov.programs import load_programs
from ombh.lab.agency import write_config
from ombh.scanner import catalog, engine  # noqa: F401  (engine registers the checks)
from ombh.scanner.base import all_check_names
from ombh.scanner.signatures import bundled
from ombh.scope import ScopeGuard, ScopePolicy
from ombh.skills import load_skills

ROOT = Path(__file__).resolve().parent.parent
PAGES = [ROOT / "README.md", ROOT / "CHANGELOG.md", ROOT / "CONTRIBUTING.md", *sorted((ROOT / "docs").glob("*.md"))]


def anchors(text: str) -> set[str]:
    heads = re.findall(r"^#+ (.+)$", re.sub(r"```.*?```", "", text, flags=re.S), re.M)
    return {re.sub(r"[^\w\- ]", "", h.lower()).strip().replace(" ", "-") for h in heads}


class DocsTests(unittest.TestCase):
    def test_every_check_has_a_topic(self):
        listed = [name for checks in catalog.TOPICS.values() for name in checks]
        self.assertEqual(sorted(listed), all_check_names())

    def test_check_table_is_up_to_date(self):
        text = (ROOT / "docs/CHECKS.md").read_text(encoding="utf-8")
        table = text.split("<!-- checks:start -->\n")[1].split("<!-- checks:end -->")[0]
        self.assertEqual(table, catalog.markdown(), "run: python3 -m ombh checks --markdown")

    def test_numbers_in_the_readme_are_true(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        checks, signatures, programs = len(all_check_names()), len(bundled()), len(load_programs())
        products = len(intel.load("servers")["products"])
        providers, playbooks = len(list_providers()), len(load_skills().skills)
        self.assertIn(f"LLM%20providers-{providers}-", text)
        self.assertIn(f"defensive%20playbooks-{playbooks}-", text)
        self.assertIn(f"official%20programs-{programs}-", text)
        for claim in (f"checks-{checks}-", f"{checks} checks and {signatures} signatures", f"signatures-{signatures}-", f"{programs} official programs", f"{products} products"):
            self.assertIn(claim, text)

    def test_numbers_of_the_bug_catalogue_are_true(self):
        page, readme = (ROOT / "docs/BUGS.md").read_text(encoding="utf-8"), (ROOT / "README.md").read_text(encoding="utf-8")
        entries = bugs.entries()
        count = {kind: [sum(e["kind"] == kind and e["sure"] == sure for e in entries) for sure in ("proof", "likely", "hint", "no")] for kind in ("named", "class")}
        for title, kind in (("Bugs with a name", "named"), ("Classes of mistakes", "class")):
            self.assertIn(f"| {title} | {' | '.join(map(str, count[kind]))} | {sum(count[kind])} |", page)
        named, classes = sum(count["named"]), sum(count["class"])
        self.assertIn(f"{named} named bugs and {classes} classes", readme)
        self.assertIn(f"named%20bugs-{named}-", readme)
        self.assertIn(f"bug%20classes-{classes}-", readme)
        self.assertIn(f"{named + classes} catalogue entries", readme)
        with gzip.open(ROOT / "ombh/intel/critical.json.gz", "rt", encoding="utf-8") as bundle:
            self.assertIn(f"{len(json.load(bundle)['bugs']):,} advisories", page)

    def test_links_inside_the_repo_work(self):
        for page in PAGES:
            text = page.read_text(encoding="utf-8")
            for link in re.findall(r"\]\(([^)\s]+)\)|(?:src|srcset|href)=\"([^\"]+)\"", text):
                link = link[0] or link[1]
                if re.match(r"[a-z]+:", link):
                    continue
                path, _, anchor = link.partition("#")
                target = (page.parent / path).resolve() if path else page
                with self.subTest(page=page.name, link=link):
                    self.assertTrue(target.exists())
                    if anchor and target.suffix == ".md":
                        self.assertIn(anchor, anchors(target.read_text(encoding="utf-8")))

    def test_practice_site_config_is_ready_to_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_config(tmp, port=8766)
            self.assertEqual([p.name for p in paths], ["scope.json", "recipe.json"])
            ScopeGuard(ScopePolicy.load(paths[0]), active=True).check("http://127.0.0.1:8766/")
            self.assertIn("jwt", json.loads(paths[1].read_text()))
            self.assertEqual(write_config(tmp), [])


if __name__ == "__main__":
    unittest.main()
