import unittest

from ombh.ai.providers import LLMResponse, extract_json
from ombh.ai.triage import build_triage_messages, evaluate_gate, triage_finding, validate_triage
from ombh.models import Finding
from ombh.scope import ScopePolicy


GOOD = {
    "is_true_positive": True,
    "confidence": "high",
    "severity": "high",
    "reason": "Server accepted price=0 and returned total 0.",
    "reproduction_steps": ["POST /api/cart with price 0", "POST /api/checkout", "Observe total 0"],
    "remediation": "Compute price server-side.",
}


class ScriptedRouter:
    def __init__(self, texts):
        self.texts = list(texts)
        self.calls = 0
        self.chain = [("openai", "scripted")]
        self.total_cost_usd = 0.0
        self.calls_made = 0

    def complete(self, messages, **kw):
        self.calls += 1
        self.calls_made += 1
        text = self.texts.pop(0)
        return LLMResponse(text=text, provider="openai", model="scripted", prompt_tokens=50, completion_tokens=30, cost_usd=0.001)

    def complete_json(self, messages, **kw):
        resp = self.complete(messages, **kw)
        parsed = extract_json(resp.text)
        if parsed is None:
            from ombh.ai.providers import LLMFormatError

            raise LLMFormatError(f"invalid JSON: {resp.text[:100]}")
        return parsed, resp


def make_finding():
    return Finding(
        title="Price tampering accepted",
        bug_class="business_logic.price_tampering",
        severity="critical",
        url="http://127.0.0.1:8765/api/checkout",
        parameter="price",
        description="price=0 accepted",
        confidence="confirmed",
        evidence=[{"request": {"method": "POST", "url": "http://x"}, "response": {"status": 200, "body": '{"total": 0}'}}],
    )


class TriageTests(unittest.TestCase):
    def test_validate_triage(self):
        self.assertEqual(validate_triage(GOOD), (True, ""))
        for key, bad in [
            ("is_true_positive", "yes"),
            ("confidence", "certain"),
            ("severity", "catastrophic"),
            ("reason", ""),
            ("reproduction_steps", "step 1"),
            ("remediation", None),
        ]:
            broken = dict(GOOD)
            broken[key] = bad
            ok, reason = validate_triage(broken)
            self.assertFalse(ok, key)
            self.assertIn(key.split("_")[0][:5], reason.lower() + key)
        missing = dict(GOOD)
        del missing["reason"]
        self.assertFalse(validate_triage(missing)[0])

    def test_triage_success_updates_finding(self):
        router = ScriptedRouter(['```json\n' + __import__("json").dumps(GOOD) + "\n```"])
        f = make_finding()
        out, err = triage_finding(router, f)
        self.assertIsNone(err)
        self.assertEqual(out.ai_review["is_true_positive"], True)
        self.assertEqual(out.ai_review["model"], "openai:scripted")
        self.assertEqual(len(out.ai_review["reproduction_steps"]), 3)
        self.assertEqual(router.calls, 1)

    def test_triage_retries_after_schema_failure(self):
        import json

        bad = dict(GOOD)
        bad["severity"] = "urgent"
        router = ScriptedRouter([json.dumps(bad), json.dumps(GOOD)])
        f = make_finding()
        out, err = triage_finding(router, f)
        self.assertIsNone(err)
        self.assertEqual(router.calls, 2)
        self.assertEqual(out.ai_review["severity"], "high")

    def test_triage_reports_invalid_json(self):
        router = ScriptedRouter(["not json at all"])
        f = make_finding()
        out, err = triage_finding(router, f)
        self.assertIn("invalid JSON", err)
        self.assertIsNone(out.ai_review)

    def test_triage_messages_include_evidence(self):
        msgs = build_triage_messages(make_finding())
        self.assertEqual(msgs[0]["role"], "system")
        self.assertIn("is_true_positive", msgs[0]["content"])
        self.assertIn("business_logic.price_tampering", msgs[1]["content"])
        self.assertIn("price=0 accepted", msgs[1]["content"])
        self.assertIn('\\"total\\": 0', msgs[1]["content"])


def _lab_policy():
    return ScopePolicy(
        engagement="unit",
        targets=["http://127.0.0.1:8765"],
        authorized=True,
        authorization_note="unit test fixture",
        allow_local=True,
    )


class TriageGateTests(unittest.TestCase):
    def test_gate_passes_clean_in_scope_finding(self):
        f = make_finding()
        f.cwe = "CWE-472"
        gate = evaluate_gate(f, scope=_lab_policy(), review=GOOD)
        self.assertTrue(gate.passed, gate.reasons)

    def test_gate_fails_without_scope_policy(self):
        f = make_finding()
        f.cwe = "CWE-472"
        gate = evaluate_gate(f, scope=None, review=GOOD)
        self.assertFalse(gate.passed)
        self.assertFalse(gate.checks["in_scope"])
        self.assertIn("no scope policy", gate.reasons["in_scope"])

    def test_gate_fails_out_of_scope_url(self):
        f = make_finding()
        f.cwe = "CWE-472"
        f.url = "https://out-of-scope.example/api/checkout"
        gate = evaluate_gate(f, scope=_lab_policy(), review=GOOD)
        self.assertFalse(gate.passed)
        self.assertFalse(gate.checks["in_scope"])

    def test_gate_requires_valid_cwe(self):
        f = make_finding()
        gate = evaluate_gate(f, scope=_lab_policy(), review=GOOD)
        self.assertFalse(gate.checks["cwe_mapping"])

    def test_gate_rejects_unredacted_secret_or_email(self):
        for body in ('{"token": "Bearer abcdefgh12345678"}', '{"email": "victim@example.com"}'):
            f = make_finding()
            f.cwe = "CWE-472"
            f.evidence = [{"request": {"method": "POST", "url": "http://127.0.0.1:8765/api/checkout"}, "response": {"status": 200, "body": body}}]
            gate = evaluate_gate(f, scope=_lab_policy(), review=GOOD)
            self.assertFalse(gate.checks["evidence_redacted"], body)

    def test_gate_rejects_unredacted_sensitive_header(self):
        f = make_finding()
        f.cwe = "CWE-472"
        f.evidence = [{"request": {"method": "GET", "url": "http://127.0.0.1:8765/", "headers": {"Authorization": "Bearer abcdefgh12345678"}}, "response": {"status": 200}}]
        gate = evaluate_gate(f, scope=_lab_policy(), review=GOOD)
        self.assertFalse(gate.checks["evidence_redacted"])

    def test_triage_downgrades_confirmed_when_gate_fails(self):
        import json

        router = ScriptedRouter([json.dumps(GOOD)])
        f = make_finding()
        out, err = triage_finding(router, f, scope=None)
        self.assertIsNone(err)
        self.assertFalse(out.ai_review["gate"]["passed"])
        self.assertEqual(out.confidence, "likely")

    def test_triage_confirms_when_gate_passes(self):
        import json

        router = ScriptedRouter([json.dumps(GOOD)])
        f = make_finding()
        f.cwe = "CWE-472"
        out, err = triage_finding(router, f, scope=_lab_policy())
        self.assertIsNone(err)
        self.assertTrue(out.ai_review["gate"]["passed"], out.ai_review["gate"]["reasons"])
        self.assertEqual(out.confidence, "confirmed")


if __name__ == "__main__":
    unittest.main()
