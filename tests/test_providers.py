import json
import os
import tempfile
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from ombh.ai.providers import (
    CostLimitExceeded,
    LLMError,
    ModelRouter,
    estimate_cost,
    extract_json,
    parse_model_spec,
)
from ombh.ai.tools import assistant_tool_call_message


class HttpErrorBody:
    def __init__(self, code, body=b"{}", headers=None):
        self.code = code
        self._body = body
        self.headers = headers or {}

    def read(self, n=-1):
        return self._body


def http_error(code, body=b"{}", headers=None):
    return urllib.error.HTTPError("https://api.test", code, "err", headers or {}, None)


class ProviderTransportTests(unittest.TestCase):
    def _router(self, responses, models, **kw):
        calls = []

        def fake_post(url, headers, body, timeout):
            calls.append({"url": url, "headers": headers, "body": body})
            nxt = responses.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        router = ModelRouter(models, http_post=fake_post, env=kw.pop("env", {}), max_retries=kw.pop("max_retries", 2), **kw)
        return router, calls

    def test_openai_request_and_tool_call_parsing(self):
        response = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "run_check", "arguments": '{"check": "sqli"}'}}],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 500},
        }
        tools = [{"type": "function", "function": {"name": "run_check", "description": "d", "parameters": {"type": "object", "properties": {"check": {"type": "string"}}}}}]
        router, calls = self._router([response], ["openai:gpt-4o-mini"], env={"OPENAI_API_KEY": "sk-test"})
        resp = router.complete([{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}], tools=tools, response_format="json")
        self.assertEqual(calls[0]["url"], "https://api.openai.com/v1/chat/completions")
        self.assertEqual(calls[0]["headers"]["Authorization"], "Bearer sk-test")
        self.assertEqual(calls[0]["body"]["model"], "gpt-4o-mini")
        self.assertEqual(calls[0]["body"]["response_format"], {"type": "json_object"})
        self.assertEqual(calls[0]["body"]["max_tokens"], 2048)
        self.assertEqual(resp.tool_calls, [{"id": "call_1", "name": "run_check", "arguments": {"check": "sqli"}}])
        self.assertEqual((resp.prompt_tokens, resp.completion_tokens), (1000, 500))
        self.assertGreater(resp.cost_usd, 0)
        self.assertTrue(resp.cost_known)

    def test_openai_base_url_override_for_openai_compatible(self):
        response = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], "usage": {}}
        router, calls = self._router([response], ["openai:local-model"], env={"OPENAI_API_KEY": "k", "OPENAI_BASE_URL": "http://127.0.0.1:9999/v1"})
        router.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(calls[0]["url"], "http://127.0.0.1:9999/v1/chat/completions")

    def test_anthropic_request_format(self):
        response = {
            "content": [
                {"type": "text", "text": "thinking"},
                {"type": "tool_use", "id": "toolu_1", "name": "list_endpoints", "input": {"limit": 5}},
            ],
            "usage": {"input_tokens": 200, "output_tokens": 50},
            "stop_reason": "tool_use",
        }
        router, calls = self._router([response], ["anthropic:claude-sonnet-4-5"], env={"ANTHROPIC_API_KEY": "ak-test"})
        messages = [
            {"role": "system", "content": "system prompt"},
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": "", "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "list_endpoints", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "t1", "content": '{"endpoints": []}'},
        ]
        tools = [{"type": "function", "function": {"name": "list_endpoints", "description": "list", "parameters": {"type": "object", "properties": {"limit": {"type": "integer"}}}}}]
        resp = router.complete(messages, tools=tools)
        call = calls[0]
        self.assertEqual(call["url"], "https://api.anthropic.com/v1/messages")
        self.assertEqual(call["headers"]["x-api-key"], "ak-test")
        self.assertEqual(call["headers"]["anthropic-version"], "2023-06-01")
        self.assertEqual(call["body"]["system"], "system prompt")
        self.assertEqual(call["body"]["tools"][0]["input_schema"], {"type": "object", "properties": {"limit": {"type": "integer"}}})
        roles = [m["role"] for m in call["body"]["messages"]]
        self.assertEqual(roles, ["user", "assistant", "user"])
        self.assertEqual(call["body"]["messages"][1]["content"][0]["type"], "tool_use")
        self.assertEqual(call["body"]["messages"][2]["content"][0]["type"], "tool_result")
        self.assertEqual(resp.text, "thinking")
        self.assertEqual(resp.tool_calls[0]["arguments"], {"limit": 5})

    def test_current_claude_models(self):
        content = [{"type": "thinking", "thinking": "", "signature": "sig"}, {"type": "tool_use", "id": "t1", "name": "list_endpoints", "input": {}}]
        answers = [{"content": content, "usage": {"input_tokens": 1_000_000, "output_tokens": 0}, "stop_reason": "tool_use"}, {"content": [{"type": "text", "text": "done"}], "stop_reason": "end_turn"}]
        router, calls = self._router(answers, ["anthropic:claude-sonnet-5-6"], env={"ANTHROPIC_API_KEY": "k"})
        messages = [{"role": "user", "content": "go"}]
        first = router.complete(messages)
        self.assertEqual((first.cost_usd, first.cost_known), (2.0, True))
        messages += [assistant_tool_call_message(first), {"role": "tool", "tool_call_id": "t1", "content": "{}"}]
        router.complete(messages)
        for call in calls:
            self.assertNotIn("temperature", call["body"])
            self.assertIn("effort", call["body"]["output_config"])
        self.assertEqual(calls[1]["body"]["messages"][1], {"role": "assistant", "content": content})

    def test_declined_request_goes_to_the_next_model(self):
        answers = [{"content": [], "stop_reason": "refusal"}, {"choices": [{"message": {"content": "ok"}}]}]
        router, _ = self._router(answers, ["anthropic:claude-sonnet-5-6", "openai:gpt-4o-mini"], env={"ANTHROPIC_API_KEY": "k", "OPENAI_API_KEY": "k"})
        self.assertEqual(router.complete([{"role": "user", "content": "go"}]).provider, "openai")

    def test_gemini_request_format(self):
        response = {
            "candidates": [
                {
                    "content": {"parts": [{"text": "calling"}, {"functionCall": {"name": "list_endpoints", "args": {"limit": 3}}}]},
                    "finishReason": "STOP",
                }
            ],
            "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
        }
        router, calls = self._router([response], ["gemini:gemini-2.0-flash"], env={"GEMINI_API_KEY": "gk-test"})
        tools = [{"type": "function", "function": {"name": "list_endpoints", "description": "list", "parameters": {"type": "object", "properties": {"limit": {"type": "integer"}}, "additionalProperties": False}}}]
        resp = router.complete([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}], tools=tools)
        call = calls[0]
        self.assertIn("/v1beta/models/gemini-2.0-flash:generateContent", call["url"])
        self.assertIn("key=gk-test", call["url"])
        self.assertEqual(call["body"]["systemInstruction"]["parts"][0]["text"], "s")
        decl = call["body"]["tools"][0]["functionDeclarations"][0]
        self.assertEqual(decl["parameters"]["type"], "OBJECT")
        self.assertNotIn("additionalProperties", decl["parameters"])
        self.assertEqual(resp.tool_calls[0]["name"], "list_endpoints")
        self.assertEqual(resp.tool_calls[0]["arguments"], {"limit": 3})
        self.assertEqual((resp.prompt_tokens, resp.completion_tokens), (10, 5))

    def test_retry_then_fallback_chain(self):
        ok = {"content": [{"type": "text", "text": "from fallback"}], "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1}}
        router, calls = self._router(
            [http_error(500), http_error(429), ok],
            ["openai:gpt-4o-mini", "anthropic:claude-sonnet-4-5"],
            env={"OPENAI_API_KEY": "k1", "ANTHROPIC_API_KEY": "k2"},
            max_retries=1,
        )
        with mock.patch("ombh.ai.providers.time.sleep"):
            resp = router.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(resp.provider, "anthropic")
        self.assertEqual(resp.text, "from fallback")
        self.assertEqual(len(calls), 3)
        self.assertEqual(resp.attempts, 3)

    def test_fatal_error_moves_to_next_provider_without_retry(self):
        ok = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], "usage": {}}
        router, calls = self._router(
            [http_error(401), ok], ["openai:gpt-4o-mini", "anthropic:claude-sonnet-4-5"], env={"OPENAI_API_KEY": "k", "ANTHROPIC_API_KEY": "k"}, max_retries=2
        )
        resp = router.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(resp.provider, "anthropic")
        self.assertEqual(len(calls), 2)

    def test_all_failed_raises(self):
        router, _ = self._router([http_error(500), http_error(500)], ["openai:gpt-4o-mini"], env={"OPENAI_API_KEY": "k"}, max_retries=0)
        with self.assertRaises(LLMError) as ctx:
            router.complete([{"role": "user", "content": "hi"}])
        self.assertIn("all models failed", str(ctx.exception))

    def test_cost_limit(self):
        ok = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1000000, "completion_tokens": 1000000}}
        router, _ = self._router([ok], ["openai:gpt-4o-mini"], env={"OPENAI_API_KEY": "k"}, cost_limit_usd=0.1)
        router.complete([{"role": "user", "content": "hi"}])
        self.assertGreater(router.total_cost_usd, 0.1)
        with self.assertRaises(CostLimitExceeded):
            router.complete([{"role": "user", "content": "hi"}])

    def test_no_provider_configured(self):
        with mock.patch.dict(os.environ, {k: "" for k in os.environ if k.endswith("_API_KEY")}, clear=False):
            with self.assertRaises(LLMError):
                ModelRouter(None)

    def test_trace_records_prompt_and_usage(self):
        ok = {"choices": [{"message": {"content": "done"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 2}}
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "trace.jsonl"
            router, _ = self._router([ok], ["openai:gpt-4o-mini"], env={"OPENAI_API_KEY": "k-secret"}, trace_path=trace)
            router.complete([{"role": "user", "content": "hello prompt"}])
            trace_text = trace.read_text()
            events = [json.loads(line) for line in trace_text.splitlines()]
        self.assertEqual(events[-1]["event"], "llm_call")
        self.assertEqual(events[-1]["status"], "ok")
        self.assertEqual(events[-1]["messages"][0]["content"], "hello prompt")
        self.assertEqual(events[-1]["prompt_tokens"], 5)
        self.assertNotIn("k-secret", trace_text)

    def test_helper_functions(self):
        self.assertEqual(parse_model_spec("openai:gpt-4o-mini"), ("openai", "gpt-4o-mini"))
        self.assertEqual(parse_model_spec("claude-sonnet-4-5"), ("anthropic", "claude-sonnet-4-5"))
        self.assertEqual(parse_model_spec("gemini-2.0-flash"), ("gemini", "gemini-2.0-flash"))
        self.assertEqual(parse_model_spec("openrouter/anthropic/claude-3.5-sonnet"), ("litellm", "openrouter/anthropic/claude-3.5-sonnet"))
        self.assertEqual(extract_json('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(extract_json('prefix {"a": {"b": 2}} suffix'), {"a": {"b": 2}})
        self.assertIsNone(extract_json("no json here"))
        self.assertIsNone(extract_json('[1,2,3]'))
        cost, known = estimate_cost("gpt-4o-mini", 1_000_000, 1_000_000)
        self.assertAlmostEqual(cost, 0.75)
        self.assertTrue(known)
        self.assertEqual(estimate_cost("unknown-model-x", 10, 10), (0.0, False))


class _MockOpenAIHandler(BaseHTTPRequestHandler):
    requests: list = []

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        self.__class__.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
        payload = {
            "choices": [{"message": {"role": "assistant", "content": "mock reply"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 4},
        }
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        return


class ProviderHttpIntegrationTests(unittest.TestCase):
    def test_openai_compatible_round_trip_over_real_http(self):
        handler = type("H", (_MockOpenAIHandler,), {"requests": []})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                router = ModelRouter(
                    ["openai:gpt-4o-mini"],
                    trace_path=Path(tmp) / "t.jsonl",
                    env={"OPENAI_API_KEY": "sk-local-mock", "OPENAI_BASE_URL": f"http://127.0.0.1:{port}/v1"},
                )
                resp = router.complete([{"role": "user", "content": "ping"}])
            self.assertEqual(resp.text, "mock reply")
            self.assertEqual(resp.provider, "openai")
            self.assertEqual(resp.prompt_tokens, 12)
            self.assertEqual(len(handler.requests), 1)
            self.assertEqual(handler.requests[0]["path"], "/v1/chat/completions")
            self.assertEqual(handler.requests[0]["auth"], "Bearer sk-local-mock")
            self.assertEqual(handler.requests[0]["body"]["model"], "gpt-4o-mini")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
