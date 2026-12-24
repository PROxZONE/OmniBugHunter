"""Permission rules for government targets, the program catalog and the ready-made scope files."""

import json
import unittest

from ombh.gov.policy import GOV_MAX_REQUESTS, GOV_MAX_RPS, GOV_MAX_WORKERS, effective_limits, is_government_host
from ombh.gov.programs import find_program, how_checked, load_programs, search_programs
from ombh.gov.templates import own_system_scope, program_scope
from ombh.scanner.engine import run_scan
from ombh.scope import ScopePolicy, ScopeViolation

VDP = {"type": "vdp", "policy_url": "https://agency.example.gov/vdp", "testing": "active", "automated_tools_allowed": True}


def policy(target="https://www.agency.gov", program=None, **more):
    return ScopePolicy(engagement="g", targets=[target], authorized=True, authorization_note="test", program=program or {}, **more)


class GovernmentHostTests(unittest.TestCase):
    def test_government_names(self):
        for host in ("www.cisa.gov", "army.mil", "data.gov.in", "uidai.nic.in", "www.gov.uk", "nhs.uk", "service.gouv.fr", "city.tokyo.lg.jp", "www.meti.go.jp", "ec.europa.eu", "ci.boston.ma.us", "a.gob.mx", "*.example.gov"):
            with self.subTest(host):
                self.assertTrue(is_government_host(host))

    def test_other_names(self):
        for host in ("example.com", "gov.example.com", "mygov.org", "notnic.in", "govtech.io", "example.org.uk", "localhost", ""):
            with self.subTest(host):
                self.assertFalse(is_government_host(host))


class GateTests(unittest.TestCase):
    def test_no_permission_no_scan(self):
        with self.assertRaises(ScopeViolation) as caught:
            effective_limits(policy())
        self.assertIn("government", str(caught.exception))

    def test_policy_address_is_needed(self):
        for url in ("", "http://agency.gov/vdp", "yes"):
            with self.subTest(url), self.assertRaises(ScopeViolation):
                effective_limits(policy(program={**VDP, "policy_url": url}))

    def test_disclosure_program_runs_gently(self):
        limits = effective_limits(policy(program=VDP, max_rps=50, max_requests=100000, workers=16))
        self.assertEqual((limits.max_rps, limits.max_requests, limits.workers), (GOV_MAX_RPS, GOV_MAX_REQUESTS, GOV_MAX_WORKERS))
        self.assertEqual(limits.capabilities, {"active"})

    def test_unlimited_speed_is_capped_too(self):
        self.assertEqual(effective_limits(policy(program=VDP, max_rps=0)).max_rps, GOV_MAX_RPS)

    def test_scanners_need_an_explicit_yes(self):
        for value in (False, None, "true", 1):
            with self.subTest(value), self.assertRaises(ScopeViolation):
                effective_limits(policy(program={**VDP, "automated_tools_allowed": value}))

    def test_intrusive_needs_contract_or_ownership(self):
        with self.assertRaises(ScopeViolation):
            effective_limits(policy(program={**VDP, "testing": "intrusive"}))

    def test_a_scan_cannot_go_beyond_the_permission(self):
        for program, options in (({**VDP, "testing": "passive"}, {"active": True}), (VDP, {"active": True, "intrusive": True})):
            with self.subTest(options), self.assertRaises(ScopeViolation):
                run_scan(policy(program=program), **options)

    def test_owner_gets_full_depth(self):
        owner = {"type": "owner", "reference": "Asset 4711, approved 2026-12-01", "testing": "intrusive"}
        limits = effective_limits(policy(program=owner, max_rps=40, max_requests=90000, workers=8))
        self.assertEqual((limits.max_rps, limits.max_requests, limits.workers), (40, 90000, 8))
        self.assertIn("intrusive", limits.capabilities)
        self.assertIn("network", limits.capabilities)

    def test_owner_must_name_the_proof(self):
        for kind in ("owner", "contract"):
            with self.subTest(kind), self.assertRaises(ScopeViolation):
                effective_limits(policy(program={"type": kind, "reference": "  "}))

    def test_owner_can_mark_an_internal_name_as_government(self):
        limits = effective_limits(policy("https://intranet.agency.example", program={"type": "vdp", "policy_url": "https://a.example/vdp", "government": True, "automated_tools_allowed": True}, max_rps=50))
        self.assertTrue(limits.government)
        self.assertEqual(limits.max_rps, GOV_MAX_RPS)

    def test_one_government_target_covers_the_whole_scope(self):
        mixed = policy(max_rps=50)
        mixed.targets = ["https://www.example.com", "https://www.agency.gov"]
        with self.assertRaises(ScopeViolation):
            effective_limits(mixed)

    def test_catalog_entries_that_forbid_testing_or_scanners(self):
        report_only = next(p for p in load_programs() if not p.authorizes_testing)
        no_scanners = next(p for p in load_programs() if p.authorizes_testing and p.automated_tools == "forbidden")
        for entry in (report_only, no_scanners):
            with self.subTest(entry.id), self.assertRaises(ScopeViolation):
                effective_limits(policy(program={**VDP, "policy_url": entry.policy_url}))


class CatalogTests(unittest.TestCase):
    def test_entries_are_complete(self):
        programs = load_programs()
        self.assertGreaterEqual(len(programs), 35)
        self.assertEqual(len({p.id for p in programs}), len(programs))
        for entry in programs:
            with self.subTest(entry.id):
                self.assertTrue(entry.policy_url.startswith("https://"))
                self.assertTrue(entry.name and entry.country and entry.report_to)
                self.assertIn(entry.automated_tools, ("forbidden", "restricted", "not_stated"))
        self.assertIn("not opened", how_checked())

    def test_search(self):
        self.assertTrue(all(p.authorizes_testing for p in search_programs(testing_only=True)))
        self.assertTrue(search_programs(country="US"))
        self.assertIsNone(find_program("no-such-program"))

    def test_scope_files_are_never_pre_approved(self):
        drafts = [program_scope(p) for p in load_programs()] + [own_system_scope("owner"), own_system_scope("contract")]
        for draft in drafts:
            with self.subTest(draft["engagement"]):
                self.assertFalse(draft["authorized"])
                self.assertEqual(draft["targets"], [])
                self.assertFalse(draft["program"].get("automated_tools_allowed", False))
                self.assertEqual(ScopePolicy.from_dict(json.loads(json.dumps(draft))).warnings, [])

    def test_filled_in_owner_scope_is_accepted(self):
        draft = own_system_scope("owner")
        draft.update(targets=["https://portal.agency.gov"], authorized=True, authorization_note="own system")
        draft["program"]["reference"] = "Asset 12, approved 2026-12-01"
        limits = effective_limits(ScopePolicy.from_dict(draft))
        self.assertEqual(limits.max_rps, 10)
        self.assertTrue({"active", "network", "time_based", "state_change"} <= limits.capabilities)
        self.assertNotIn("intrusive", limits.capabilities)


if __name__ == "__main__":
    unittest.main()
