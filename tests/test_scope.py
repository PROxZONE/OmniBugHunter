import unittest

from ombh.scope import BudgetExceeded, ScopeGuard, ScopePolicy, ScopeViolation


def make_policy(**kw):
    defaults = dict(
        engagement="test",
        targets=["https://app.example.com"],
        authorized=True,
        authorization_note="bug bounty program #123",
        exclude=["/api/account/delete", "admin.example.com"],
        max_rps=0,
        max_requests=5,
        allow_local=False,
    )
    defaults.update(kw)
    return ScopePolicy(**defaults)


class ScopeTests(unittest.TestCase):
    def test_requires_authorization(self):
        with self.assertRaises(ScopeViolation):
            ScopeGuard(make_policy(authorized=False))
        with self.assertRaises(ScopeViolation):
            ScopeGuard(make_policy(authorization_note="   "))

    def test_allows_in_scope_and_blocks_others(self):
        guard = ScopeGuard(make_policy())
        guard.check("https://app.example.com/api/cart")
        guard.check("https://app.example.com/api/cart?x=1")
        for url in [
            "https://evil.com/",
            "https://app.example.com.evil.com/",
            "http://app.example.com/",  # scheme mismatch
            "https://app.example.com:8443/",
            "https://api.example.com/",
            "ftp://app.example.com/",
            "https://user:pass@app.example.com/",
        ]:
            with self.subTest(url=url), self.assertRaises(ScopeViolation):
                guard.check(url)

    def test_exclusions(self):
        guard = ScopeGuard(make_policy())
        with self.assertRaises(ScopeViolation):
            guard.check("https://app.example.com/api/account/delete")
        with self.assertRaises(ScopeViolation):
            guard.check("https://admin.example.com/login")

    def test_wildcard_subdomains_and_base_path(self):
        guard = ScopeGuard(make_policy(targets=["https://*.example.com"], exclude=[]))
        guard.check("https://app.example.com/")
        guard.check("https://api.example.com/v1")
        with self.assertRaises(ScopeViolation):
            guard.check("https://example.com/")
        with self.assertRaises(ScopeViolation):
            guard.check("https://notexample.com/")

        guard2 = ScopeGuard(make_policy(targets=["https://example.com/staging"], exclude=[]))
        guard2.check("https://example.com/staging/app")
        with self.assertRaises(ScopeViolation):
            guard2.check("https://example.com/prod/app")

    def test_local_and_metadata_blocked_by_default(self):
        guard = ScopeGuard(make_policy())
        for url in ["http://127.0.0.1:3000/", "http://localhost/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/"]:
            with self.subTest(url=url), self.assertRaises(ScopeViolation):
                guard.check(url)
        local_guard = ScopeGuard(make_policy(targets=["http://127.0.0.1:8765"], allow_local=True, exclude=[]))
        local_guard.check("http://127.0.0.1:8765/api")
        with self.assertRaises(ScopeViolation):
            local_guard.check("http://169.254.169.254/")

    def test_budget_and_rps(self):
        guard = ScopeGuard(make_policy(max_requests=3))
        for _ in range(3):
            guard.acquire()
        with self.assertRaises(BudgetExceeded):
            guard.acquire()
        self.assertEqual(guard.requests_made, 3)

        import time

        timed = ScopeGuard(make_policy(max_rps=20, max_requests=50))
        start = time.monotonic()
        for _ in range(5):
            timed.acquire()
        elapsed = time.monotonic() - start
        self.assertGreaterEqual(elapsed, 0.15)  # 5 requests at 20 rps ≈ 4 intervals of 50ms

    def test_identity_headers(self):
        guard = ScopeGuard(make_policy(identities={"alice": {"headers": {"X-Session": "a"}}}))
        self.assertEqual(guard.identity_headers("alice"), {"X-Session": "a"})
        with self.assertRaises(KeyError):
            guard.identity_headers("bob")


if __name__ == "__main__":
    unittest.main()
