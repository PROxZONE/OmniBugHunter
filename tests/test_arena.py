"""The planted flaws of the Arena practice site must be found, and its fixed twin must stay quiet."""

import copy
import threading
import unittest

from ombh.lab.arena import IDENTITIES, RECIPE, make_arena
from ombh.scanner.engine import run_scan
from ombh.scope import ScopePolicy

# check, bug class, address
PLANTED = [
    ("dom_clobbering", "client.dom_clobbering", "/static/shop.js"),
    ("llm_output", "llm.unsafe_output", "/assistant"),
    ("mfa", "auth.mfa", "/mfa"),
    ("mfa", "auth.mfa", "/mfa/account"),
    ("oauth", "auth.oauth", "/oauth/authorize"),
    ("padding_oracle", "crypto.padding_oracle", "/ticket"),
    ("post_message", "client.post_message", "/static/shop.js"),
    ("predictable_session", "auth.predictable_session", ""),
    ("prototype_pollution", "client.prototype_pollution", "/static/shop.js"),
    ("rag_injection", "llm.indirect_injection", "/kb/ask"),
    ("request_filter", "technology.request_filter", ""),
    ("saml", "auth.saml", "/saml/acs"),
    ("second_order_sqli", "injection.sql_second_order", "/account"),
    ("server_prototype_pollution", "injection.prototype_pollution", "/api/settings"),
    ("shellshock", "injection.shellshock", "/cgi-bin/status"),
    ("spring4shell", "injection.spring4shell", "/orders"),
    ("sqli", "injection.sql", "/goods"),
    ("sqli", "injection.sql", "/price"),
    ("ssrf", "ssrf.server_side_request", "/preview"),
    ("struts_ognl", "injection.struts_ognl", "/portal.action"),
    ("text4shell", "injection.text4shell", "/greet"),
    ("workflow", "business_logic.workflow.skipped_step", "/shop/finish"),
    ("workflow", "business_logic.workflow.replay", "/shop/finish"),
    ("workflow", "business_logic.workflow.discount_stacking", "/shop/voucher"),
]


def scan(safe, **options):
    server = make_arena(safe=safe)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    policy = ScopePolicy(engagement="arena", targets=[base], authorized=True, authorization_note="own practice site", allow_local=True, max_rps=0, max_requests=60000, identities=copy.deepcopy(IDENTITIES))
    try:
        return base, run_scan(policy, recipe=copy.deepcopy(RECIPE), **{"active": True, "intrusive": True, **options})
    finally:
        server.shutdown()
        server.server_close()


class ArenaTests(unittest.TestCase):
    def test_every_planted_flaw_is_found(self):
        base, result = scan(safe=False)
        self.assertEqual(result.stats.errors, [])
        self.assertTrue(result.stats.finished)
        found = {(f.check, f.bug_class, f.url.replace(base, "").split("?")[0]) for f in result.findings}
        for check, bug_class, path in PLANTED:
            with self.subTest(check=check, path=path):
                self.assertTrue(any(c == check and b == bug_class and p.startswith(path) for c, b, p in found), f"{check} did not report {bug_class} at {path}")

    def test_fixed_twin_has_no_false_alarms(self):
        base, result = scan(safe=True)
        self.assertEqual(result.stats.errors, [])
        self.assertEqual([(f.check, f.url.replace(base, ""), f.title) for f in result.findings], [])


if __name__ == "__main__":
    unittest.main()
