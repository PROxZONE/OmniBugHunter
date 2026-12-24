"""The planted flaws of the second practice site must be found, and its fixed twin must stay quiet."""

import copy
import threading
import unittest

from ombh.lab.agency import IDENTITIES, RECIPE, make_agency
from ombh.scanner.engine import run_scan
from ombh.scope import ScopePolicy

# check, bug class, address
PLANTED = [
    ("backup_files", "exposure.backup_file", "/.git/config"),
    ("bola", "access_control.bola", "/api/citizens/alice"),
    ("bola_write", "access_control.bola_write", "/api/citizens/bob/email"),
    ("cache_deception", "cache.deception", "/my/profile"),
    ("cache_poisoning", "cache.poisoning", "/news"),
    ("csrf", "csrf.missing_token", "/comments"),
    ("dom_xss", "injection.dom_xss", "/welcome"),
    ("exposed_files", "exposure.sensitive_file", "/.git/HEAD"),
    ("file_upload", "injection.file_upload", "/upload"),
    ("forbidden_bypass", "access_control.forbidden_bypass", "/internal/"),
    ("graphql", "api.graphql_introspection", "/graphql"),
    ("graphql_settings", "api.graphql_settings", "/graphql"),
    ("hidden_fields", "access_control.mass_assignment", "/api/register"),
    ("jsonp", "injection.jsonp", "/api/jsonp"),
    ("jwt", "auth.jwt_algorithm_confusion", "/api/staff/me"),
    ("llm_injection", "llm.prompt_injection", "/assistant"),
    ("missing_auth", "access_control.missing_authentication", "/api/reports"),
    ("path_traversal", "injection.path_traversal", "/download"),
    ("reset_poisoning", "auth.reset_poisoning", "/forgot"),
    ("secrets", "exposure.secret", "/static/app.js"),
    ("sensitive_data", "exposure.sensitive_data", "/residents"),
    ("signatures", "exposure.admin_console", "/manager/html"),
    ("source_maps", "exposure.source_map", "/static/app.js.map"),
    ("stored_xss", "injection.stored_xss", "/comments"),
    ("verb_tampering", "access_control.verb_tampering", ""),
    ("vulnerable_js", "component.vulnerable_library", "/static/jquery-1.8.0.min.js"),
    ("websocket_origin", "csrf.websocket_hijacking", "/ws"),
]


def scan(safe, **options):
    server = make_agency(safe=safe)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    policy = ScopePolicy(engagement="agency", targets=[base], authorized=True, authorization_note="own practice site", allow_local=True, max_rps=0, max_requests=60000, identities=copy.deepcopy(IDENTITIES))
    try:
        return base, run_scan(policy, recipe=copy.deepcopy(RECIPE), **{"active": True, "intrusive": True, **options})
    finally:
        server.shutdown()
        server.server_close()


class AgencyTests(unittest.TestCase):
    def test_every_planted_flaw_is_found(self):
        base, result = scan(safe=False)
        self.assertEqual(result.stats.errors, [])
        self.assertTrue(result.stats.finished)
        found = {(f.check, f.bug_class, f.url.replace(base, "")) for f in result.findings}
        for check, bug_class, path in PLANTED:
            with self.subTest(check):
                self.assertTrue(any(c == check and b == bug_class and p.startswith(path) for c, b, p in found), f"{check} did not report {bug_class} at {path}")

    def test_fixed_twin_has_no_false_alarms(self):
        base, result = scan(safe=True)
        self.assertEqual(result.stats.errors, [])
        # The open API document is public on both sites; that note is true.
        self.assertEqual([(f.check, f.url.replace(base, ""), f.title) for f in result.findings if f.bug_class != "exposure.api_docs"], [])

    def test_a_default_scan_sends_no_test_attacks(self):
        base, result = scan(safe=False, active=False, intrusive=False)
        self.assertIn("path_traversal", result.stats.checks_skipped)
        self.assertIn("file_upload", result.stats.checks_skipped)
        classes = {f.bug_class for f in result.findings}
        self.assertIn("exposure.secret", classes)
        self.assertFalse(classes & {"injection.path_traversal", "injection.stored_xss", "injection.file_upload", "access_control.bola_write"})

    def test_saved_values_are_masked(self):
        _, result = scan(safe=False, check_names=["secrets", "sensitive_data"])
        text = repr([f.to_dict() for f in result.findings])
        self.assertTrue(result.findings)
        self.assertNotIn("AKIA" + "Q3EGXK7ZPL2VN8RT", text)
        self.assertNotIn("2341 2341 2346", text)


if __name__ == "__main__":
    unittest.main()
