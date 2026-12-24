import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from ombh.ai.agent import HunterAgent
from ombh.ai.providers import LLMResponse, ModelRouter
from ombh.ai.tools import TOOL_SCHEMAS, ToolRegistry
from ombh.http import HttpClient
from ombh.lab.app import make_server
from ombh.scope import ScopeGuard, ScopePolicy
from ombh.store import FindingsStore


class FakeRouter:
    def __init__(self, scripted: list[LLMResponse]):
        self.scripted = list(scripted)
        self.chain = [("openai", "fake-model")]
        self.total_cost_usd = 0.0
        self.total_prompt_tokens = 0
        self.total_completion_tokens = 0
        self.calls = 0
        self.trace_path = None
        self.seen_messages = []

    def complete(self, messages, tools=None, response_format=None, max_tokens=None, temperature=None):
        self.seen_messages.append(json.loads(json.dumps(messages)))
        resp = self.scripted.pop(0)
        self.calls += 1
        self.total_cost_usd += resp.cost_usd
        self.total_prompt_tokens += resp.prompt_tokens
        self.total_completion_tokens += resp.completion_tokens
        return resp


def _ctx(base_url: str, recipe=None):
    policy = ScopePolicy(
        engagement="unit",
        targets=[base_url],
        authorized=True,
        authorization_note="local lab",
        allow_local=True,
        max_rps=100,
        max_requests=500,
        identities={"alice": {"headers": {"X-Session": "token-alice"}}},
    )
    guard = ScopeGuard(policy, active=True)
    return guard, policy


class AgentLoopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server("127.0.0.1", 0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _make_ctx(self, recipe=None):
        guard, _ = _ctx(self.base, recipe)
        from ombh.scanner.base import DiscoveryResult, DiscoveredEndpoint, ScanContext

        disc = DiscoveryResult(pages=[self.base + "/"], endpoints=[DiscoveredEndpoint(method="GET", url=self.base + "/search", params=["q"], source="crawl")])
        return ScanContext(base_url=self.base, client=HttpClient(guard), guard=guard, recipe=recipe or {}, discovery=disc, active=True)

    def test_schema_definitions_and_risk(self):
        names = {t["function"]["name"] for t in TOOL_SCHEMAS}
        self.assertEqual(
            names,
            {
                "list_endpoints", "http_probe", "list_checks", "run_check", "run_checks",
                "search_payloads", "list_findings", "create_finding", "finish",
            },
        )
        ctx = self._make_ctx()
        reg = ToolRegistry(ctx, FindingsStore())
        self.assertEqual(reg.risk_of("http_probe", {"method": "GET", "url": self.base}), "safe")
        self.assertEqual(reg.risk_of("http_probe", {"method": "POST", "url": self.base}), "active")
        self.assertEqual(reg.risk_of("run_check", {"check": "sqli"}), "active")

    def test_http_probe_respects_scope_and_approval(self):
        ctx = self._make_ctx()
        reg = ToolRegistry(ctx, FindingsStore())
        denied = reg.execute("http_probe", {"method": "POST", "url": self.base + "/api/cart"}, approval_fn=lambda *a: False)
        self.assertIn("denied", denied["error"])
        allowed = reg.execute("http_probe", {"method": "POST", "url": self.base + "/api/cart", "json_body": {"product_id": 1, "quantity": 1, "price": 1}}, approval_fn=lambda *a: True)
        self.assertEqual(allowed["status"], 200)
        out_of_scope = reg.execute("http_probe", {"method": "GET", "url": "https://example.com/"})
        self.assertIn("scope violation", out_of_scope["error"])

    def test_agent_loop_tools_approval_and_trace(self):
        ctx = self._make_ctx()
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(Path(tmp) / "findings.json")
            script = [
                LLMResponse(text="", provider="openai", model="fake", tool_calls=[{"id": "c1", "name": "list_endpoints", "arguments": {"limit": 5}}], prompt_tokens=10, completion_tokens=5, cost_usd=0.01),
                LLMResponse(text="", provider="openai", model="fake", tool_calls=[{"id": "c2", "name": "run_check", "arguments": {"check": "headers"}}], prompt_tokens=10, completion_tokens=5, cost_usd=0.01),
                LLMResponse(
                    text="",
                    provider="openai",
                    model="fake",
                    tool_calls=[
                        {
                            "id": "c3",
                            "name": "create_finding",
                            "arguments": {
                                "title": "Test AI finding",
                                "bug_class": "auth.test_issue",
                                "severity": "medium",
                                "url": self.base + "/x",
                                "description": "desc",
                                "evidence_summary": "observed",
                            },
                        },
                        {"id": "c4", "name": "finish", "arguments": {"summary": "all done", "untested": ["race"]}},
                    ],
                    prompt_tokens=10,
                    completion_tokens=5,
                    cost_usd=0.01,
                ),
            ]
            router = FakeRouter(script)
            approvals = []

            def approval(name, risk, args):
                approvals.append((name, risk))
                return False  # deny active tool run_check

            agent = HunterAgent(router, ctx, store, max_steps=5, max_cost_usd=1.0, approval_fn=approval, trace_dir=tmp, playbooks=[])
            run = agent.run()
            self.assertEqual(run.stop_reason, "finished")
            self.assertEqual(run.summary, "all done")
            self.assertEqual(run.untested, ["race"])
            self.assertEqual(run.steps, 3)
            self.assertEqual(approvals, [("run_check", "active")])
            # safe tools ran, active tool was denied, create_finding stored
            self.assertTrue(any(tc["name"] == "list_endpoints" and "endpoints" in tc["result"] for tc in run.tool_calls))
            denied_run = next(tc for tc in run.tool_calls if tc["name"] == "run_check")
            self.assertIn("denied", denied_run["result"]["error"])
            stored = store.all()
            self.assertEqual(len(stored), 1)
            self.assertEqual(stored[0].source, "ai:fake-model")
            self.assertEqual(stored[0].evidence[0]["notes"], "observed")
            # trace captures prompts, tool calls and outputs
            trace_file = Path(run.trace_path)
            events = [json.loads(l) for l in trace_file.read_text().splitlines()]
            kinds = [e["event"] for e in events]
            self.assertIn("agent_start", kinds)
            self.assertIn("assistant", kinds)
            self.assertIn("tool_result", kinds)
            self.assertIn("agent_end", kinds)
            first_prompt = next(e for e in events if e["event"] == "assistant")
            self.assertEqual(first_prompt["step"], 1)
            self.assertEqual(first_prompt["tool_calls"][0]["name"], "list_endpoints")
            # system prompt rendered with engagement variables and no unresolved placeholders
            sys_msg = router.seen_messages[0][0]["content"]
            self.assertIn("unit", sys_msg)
            self.assertNotIn("{{", sys_msg)

    def test_agent_stops_on_cost_limit(self):
        ctx = self._make_ctx()
        store = FindingsStore()
        script = [LLMResponse(text="", provider="openai", model="fake", tool_calls=[{"id": "c1", "name": "list_endpoints", "arguments": {}}], cost_usd=2.0)]
        router = FakeRouter(script)
        agent = HunterAgent(router, ctx, store, max_steps=5, max_cost_usd=1.0, playbooks=[])
        run = agent.run()
        self.assertEqual(run.stop_reason, "cost_limit")
        self.assertEqual(run.steps, 1)

    def test_agent_max_steps(self):
        ctx = self._make_ctx()
        store = FindingsStore()
        script = [LLMResponse(text="", provider="openai", model="fake", tool_calls=[{"id": f"c{i}", "name": "list_endpoints", "arguments": {}}]) for i in range(3)]
        router = FakeRouter(script)
        agent = HunterAgent(router, ctx, store, max_steps=2, max_cost_usd=10.0, playbooks=[])
        run = agent.run()
        self.assertEqual(run.stop_reason, "max_steps")
        self.assertEqual(run.steps, 2)

    def test_new_tools_discover_checks_payloads_and_findings(self):
        ctx = self._make_ctx()
        store = FindingsStore()
        reg = ToolRegistry(ctx, store, source_label="ai:test")
        checks = reg.execute("list_checks", {})
        names = {c["name"] for c in checks["checks"]}
        self.assertIn("deserialization", names)
        self.assertIn("sqli", names)
        payload_hits = reg.execute("search_payloads", {"query": "rO0AB"})
        self.assertTrue(any(m["category"] == "deserialization.java" for m in payload_hits["matches"]))
        go = reg.execute("search_payloads", {"category": "ssti.go"})
        self.assertTrue(go["payloads"])
        cats = reg.execute("search_payloads", {})
        self.assertGreaterEqual(len(cats["categories"]), 30)
        created = reg.execute(
            "create_finding",
            {
                "title": "Price tampering",
                "bug_class": "business_logic.price_tampering",
                "severity": "high",
                "url": self.base + "/cart",
                "description": "client price accepted",
                "evidence_summary": "total=1",
            },
        )
        self.assertTrue(created["stored"])
        listing = reg.execute("list_findings", {"severity": "high"})
        self.assertEqual(listing["total"], 1)
        self.assertEqual(listing["findings"][0]["title"], "Price tampering")

    def test_tool_validation_errors_are_actionable(self):
        ctx = self._make_ctx()
        reg = ToolRegistry(ctx, FindingsStore())
        missing = reg.execute("run_check", {})
        self.assertIn("missing required argument", missing["error"])
        self.assertIn("check", missing["error"])
        wrong_type = reg.execute("list_endpoints", {"limit": "many"})
        self.assertIn("must be integer", wrong_type["error"])
        extra = reg.execute("list_checks", {"bogus": 1})
        self.assertIn("unexpected argument", extra["error"])
        unknown = reg.execute("explode", {})
        self.assertIn("unknown tool", unknown["error"])
        bad_cat = reg.execute("search_payloads", {"category": "nope"})
        self.assertIn("unknown payload category", bad_cat["error"])
        self.assertIn("ssti.go", bad_cat["error"])

    def test_agent_has_no_more_rights_than_a_scan(self):
        ctx = self._make_ctx()
        program = {"type": "vdp", "government": True, "policy_url": "https://agency.example/vdp", "automated_tools_allowed": True}
        for level, blocked in (("active", ["services", "bola_write"]), ("passive", ["services", "bola_write", "sqli"])):
            policy = ScopePolicy(engagement="g", targets=[self.base], authorized=True, authorization_note="x", allow_local=True, program={**program, "testing": level})
            ctx.guard = ScopeGuard(policy)
            reg = ToolRegistry(ctx, FindingsStore(None))
            offered = {c["name"] for c in reg.execute("list_checks", {})["checks"]}
            self.assertIn("headers", offered)
            self.assertFalse(offered & set(blocked))
            for row in reg.execute("run_checks", {"checks": blocked}, approval_fn=lambda *a: True)["results"]:
                self.assertIn("error", row)
        result = reg.execute("http_probe", {"method": "POST", "url": self.base + "/api/login"}, approval_fn=lambda *a: True)
        self.assertIn("reading only", result["error"])

    def test_government_playbook_is_loaded_for_government_targets(self):
        from ombh.ai.agent import HunterAgent

        class Router:
            chain = [("x", "y")]

        ctx = self._make_ctx()
        self.assertNotIn("government", HunterAgent(Router(), ctx, FindingsStore(None)).playbooks)
        ctx.guard = ScopeGuard(ScopePolicy(engagement="g", targets=[self.base], authorized=True, authorization_note="x", allow_local=True, program={"type": "owner", "reference": "asset 1", "government": True}))
        agent = HunterAgent(Router(), ctx, FindingsStore(None))
        self.assertEqual(agent.playbooks[0], "government")
        self.assertIn("Playbook: servers", agent._system_prompt())

    def test_run_checks_isolates_a_failing_check(self):
        ctx = self._make_ctx()
        reg = ToolRegistry(ctx, FindingsStore())
        from ombh.scanner.headers import SecurityHeadersCheck

        with mock.patch.object(SecurityHeadersCheck, "run", side_effect=RuntimeError("boom")):
            res = reg.execute("run_checks", {"checks": ["headers", "deserialization"]}, approval_fn=lambda *a: True)
        self.assertEqual(res["results"][0]["check"], "headers")
        self.assertIn("boom", res["results"][0]["error"])
        self.assertEqual(res["results"][1]["check"], "deserialization")
        self.assertIn("findings", res["results"][1])

    def test_agent_self_corrects_after_tool_validation_error(self):
        ctx = self._make_ctx()
        store = FindingsStore()
        script = [
            LLMResponse(text="", provider="openai", model="fake", tool_calls=[{"id": "c1", "name": "run_check", "arguments": {}}]),
            LLMResponse(text="", provider="openai", model="fake", tool_calls=[{"id": "c2", "name": "finish", "arguments": {"summary": "recovered"}}]),
        ]
        router = FakeRouter(script)
        agent = HunterAgent(router, ctx, store, max_steps=4, max_cost_usd=1.0, playbooks=[])
        run = agent.run()
        self.assertEqual(run.stop_reason, "finished")
        self.assertIn("missing required argument", run.tool_calls[0]["result"]["error"])
        self.assertEqual(run.steps, 2)

    def test_agent_blocks_repeated_failing_call(self):
        ctx = self._make_ctx()
        store = FindingsStore()
        bad = LLMResponse(text="", provider="openai", model="fake", tool_calls=[{"id": "c", "name": "run_check", "arguments": {}}])
        script = [bad, bad, bad, LLMResponse(text="", provider="openai", model="fake", tool_calls=[{"id": "f", "name": "finish", "arguments": {"summary": "done"}}])]
        router = FakeRouter(script)
        with tempfile.TemporaryDirectory() as tmp:
            agent = HunterAgent(router, ctx, store, max_steps=6, max_cost_usd=1.0, trace_dir=tmp, playbooks=[])
            run = agent.run()
            calls = [tc for tc in run.tool_calls if tc["name"] == "run_check"]
            self.assertIn("blocked", calls[2]["result"]["error"])
            events = [json.loads(line) for line in Path(run.trace_path).read_text().splitlines()]
            self.assertTrue(any(e["event"] == "tool_retry_blocked" for e in events))

    def test_agent_recovers_from_unexpected_router_error(self):
        ctx = self._make_ctx()
        store = FindingsStore()

        class BrokenRouter(FakeRouter):
            def complete(self, messages, tools=None, response_format=None, max_tokens=None, temperature=None):
                raise ValueError("transport exploded")

        router = BrokenRouter([])
        with tempfile.TemporaryDirectory() as tmp:
            agent = HunterAgent(router, ctx, store, max_steps=3, max_cost_usd=1.0, trace_dir=tmp, playbooks=[])
            run = agent.run()
            self.assertIn("llm_error", run.stop_reason)
            self.assertIn("ValueError", run.stop_reason)
            events = [json.loads(line) for line in Path(run.trace_path).read_text().splitlines()]
            self.assertTrue(any(e["event"] == "agent_error" for e in events))

    def test_agent_compacts_long_conversation(self):
        ctx = self._make_ctx()
        store = FindingsStore()
        script = [LLMResponse(text="", provider="openai", model="fake", tool_calls=[{"id": f"c{i}", "name": "list_endpoints", "arguments": {}}]) for i in range(18)]
        router = FakeRouter(script)
        agent = HunterAgent(router, ctx, store, max_steps=18, max_cost_usd=10.0, playbooks=[])
        run = agent.run()
        self.assertEqual(run.stop_reason, "max_steps")
        self.assertTrue(all(len(m) <= 30 for m in router.seen_messages))
        self.assertIn("trimmed", router.seen_messages[-1][2]["content"])


class _MockLLMHandler(BaseHTTPRequestHandler):
    """OpenAI-compatible mock that scripts an agent: run_check -> create_finding -> finish."""

    step = 0

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        _body = json.loads(self.rfile.read(length) or b"{}")
        cls = self.__class__
        cls.step += 1
        if cls.step == 1:
            msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "run_check", "arguments": '{"check": "headers"}'}}]}
            finish = "tool_calls"
        elif cls.step == 2:
            msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "call_2", "type": "function", "function": {"name": "finish", "arguments": '{"summary": "done via mock llm", "untested": []}'}}]}
            finish = "tool_calls"
        else:
            msg = {"role": "assistant", "content": "final"}
            finish = "stop"
        data = json.dumps({"choices": [{"message": msg, "finish_reason": finish}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        return


class AgentHttpIntegrationTests(unittest.TestCase):
    """Real HTTP transport (Router -> mock OpenAI-compatible server -> tools -> lab)."""

    def test_full_agent_round_trip(self):
        llm_client = _MockLLMHandler
        server = ThreadingHTTPServer(("127.0.0.1", 0), _MockLLMHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        lab = make_server("127.0.0.1", 0)
        base = f"http://127.0.0.1:{lab.server_address[1]}"
        threading.Thread(target=lab.serve_forever, daemon=True).start()
        try:
            env = {"OPENAI_API_KEY": "sk-mock-key", "OPENAI_BASE_URL": f"http://127.0.0.1:{port}/v1"}
            with tempfile.TemporaryDirectory() as tmp:
                with mock.patch.dict(os.environ, env, clear=False):
                    router = ModelRouter(["openai:gpt-4o-mini"], trace_path=Path(tmp) / "llm.jsonl")
                    guard, _ = _ctx(base)
                    from ombh.scanner.base import DiscoveryResult, ScanContext

                    ctx = ScanContext(base_url=base, client=HttpClient(guard), guard=guard, discovery=DiscoveryResult(pages=[base + "/"]), active=True)
                    store = FindingsStore(Path(tmp) / "findings.json")
                    agent = HunterAgent(router, ctx, store, max_steps=5, max_cost_usd=1.0, approval_fn=lambda *a: True, trace_dir=tmp, playbooks=[])
                    run = agent.run()
                self.assertEqual(run.stop_reason, "finished")
                self.assertEqual(run.summary, "done via mock llm")
                self.assertEqual(run.model, "openai:gpt-4o-mini")
                self.assertGreater(run.cost_usd, 0)
                self.assertGreaterEqual(len(store.all()), 5)  # headers check stored findings
                self.assertTrue(any(f.source == "ai:gpt-4o-mini" for f in store.all()))
                trace_text = Path(run.trace_path).read_text()
                self.assertIn('"event": "assistant"', trace_text)
                self.assertIn('"event": "tool_result"', trace_text)
                self.assertNotIn("sk-mock-key", trace_text)
        finally:
            server.shutdown()
            server.server_close()
            lab.shutdown()
            lab.server_close()


class PromptLoaderTests(unittest.TestCase):
    def test_load_prompt_reads_front_matter_and_renders_variables(self):
        from ombh.ai.prompts import load_prompt

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "demo.md").write_text(
                "---\nname: demo\ntask: review\nversion: 7\n---\nHello {{ user }}!\n"
            )
            prompt = load_prompt("demo", tmp)
            self.assertEqual(prompt.name, "demo")
            self.assertEqual(prompt.task, "review")
            self.assertEqual(prompt.version, "7")
            self.assertEqual(prompt.render(user="alice"), "Hello alice!")
            with self.assertRaises(KeyError) as missing:
                prompt.render()
            self.assertIn("user", str(missing.exception))

    def test_load_prompt_rejects_missing_file(self):
        from ombh.ai.prompts import load_prompt

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                load_prompt("missing", tmp)


if __name__ == "__main__":
    unittest.main()
