"""Provider-agnostic LLM routing.

Every provider is reached over its public HTTP API (or the optional `litellm`
package), model calls go through a fallback chain, and each call records model,
token usage, latency, cost and errors to a JSONL trace.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ..models import redact_text


class LLMError(RuntimeError):
    pass


class CostLimitExceeded(LLMError):
    pass


class LLMFormatError(LLMError):
    pass


@dataclass
class ProviderSpec:
    name: str
    kind: str  # openai | anthropic | gemini | litellm
    env_keys: tuple[str, ...]
    base_url: str
    default_model: str
    local: bool = False
    extra_headers: dict[str, str] = field(default_factory=dict)


PROVIDERS: dict[str, ProviderSpec] = {
    "openai": ProviderSpec("openai", "openai", ("OPENAI_API_KEY",), "https://api.openai.com/v1", "gpt-4o-mini"),
    "anthropic": ProviderSpec("anthropic", "anthropic", ("ANTHROPIC_API_KEY",), "https://api.anthropic.com", "claude-sonnet-5-6"),
    "gemini": ProviderSpec("gemini", "gemini", ("GEMINI_API_KEY", "GOOGLE_API_KEY"), "https://generativelanguage.googleapis.com", "gemini-2.0-flash"),
    "openrouter": ProviderSpec("openrouter", "openai", ("OPENROUTER_API_KEY",), "https://openrouter.ai/api/v1", "openrouter/auto"),
    "groq": ProviderSpec("groq", "openai", ("GROQ_API_KEY",), "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
    "deepseek": ProviderSpec("deepseek", "openai", ("DEEPSEEK_API_KEY",), "https://api.deepseek.com/v1", "deepseek-chat"),
    "mistral": ProviderSpec("mistral", "openai", ("MISTRAL_API_KEY",), "https://api.mistral.ai/v1", "mistral-large-latest"),
    "together": ProviderSpec("together", "openai", ("TOGETHER_API_KEY",), "https://api.together.xyz/v1", "meta-llama/Llama-3.3-70B-Instruct-Turbo"),
    "xai": ProviderSpec("xai", "openai", ("XAI_API_KEY",), "https://api.x.ai/v1", "grok-3-mini"),
    "fireworks": ProviderSpec("fireworks", "openai", ("FIREWORKS_API_KEY",), "https://api.fireworks.ai/inference/v1", "accounts/fireworks/models/llama-v3p3-70b-instruct"),
    "ollama": ProviderSpec("ollama", "openai", (), "http://127.0.0.1:11434/v1", "llama3.1", local=True),
    "litellm": ProviderSpec("litellm", "litellm", ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY"), "", ""),
}

# USD per 1M tokens (input, output). Approximate list prices; unknown models cost 0 and are flagged.
PRICING: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.0),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1": (2.0, 8.0),
    "gpt-5-mini": (0.25, 2.0),
    "gpt-5": (1.25, 10.0),
    "claude-fable-5-2": (8.0, 40.0),
    "claude-opus-5-6": (4.0, 20.0),
    "claude-opus-5-5": (4.0, 20.0),
    "claude-sonnet-5-6": (2.0, 10.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-sonnet-4-6": (3.0, 15.0),
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-haiku-4-5": (1.0, 5.0),
    "claude-3-5-haiku-latest": (0.80, 4.0),
    "claude-3-5-sonnet-latest": (3.0, 15.0),
    "claude-sonnet-4-5": (3.0, 15.0),
    "claude-opus-4-1": (15.0, 75.0),
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-2.5-pro": (1.25, 10.0),
    "deepseek-chat": (0.27, 1.10),
    "deepseek-reasoner": (0.55, 2.19),
    "llama-3.3-70b-versatile": (0.59, 0.79),
    "mistral-large-latest": (2.0, 6.0),
    "grok-3-mini": (0.30, 0.50),
    "openrouter/auto": (0.0, 0.0),
}


def estimate_cost(model: str, prompt_tokens: int, completion_tokens: int) -> tuple[float, bool]:
    key = model.split("/")[-1].lower() if "/" in model and model.lower() not in PRICING else model.lower()
    for k in (model.lower(), key):
        if k in PRICING:
            pin, pout = PRICING[k]
            return (prompt_tokens * pin + completion_tokens * pout) / 1_000_000, True
    return 0.0, False


def provider_available(spec: ProviderSpec) -> bool:
    if spec.local:
        return True
    return any(os.environ.get(k) for k in spec.env_keys)


def list_providers() -> list[dict[str, Any]]:
    out = []
    for name, spec in PROVIDERS.items():
        out.append(
            {
                "provider": name,
                "kind": spec.kind,
                "available": provider_available(spec),
                "env_keys": list(spec.env_keys),
                "default_model": spec.default_model or "(provider/model)",
                "local": spec.local,
            }
        )
    return out


def parse_model_spec(spec: str) -> tuple[str, str]:
    """'anthropic:claude-sonnet-5-6' -> ('anthropic', 'claude-sonnet-5-6').
    Bare model names are inferred from the prefix."""
    if ":" in spec:
        provider, model = spec.split(":", 1)
        if provider in PROVIDERS:
            return provider, model
        # not a known provider prefix: treat as litellm model string (e.g. 'openrouter/...' or 'huggingface/...')
        return "litellm", spec
    low = spec.lower()
    if low.startswith(("claude", "anthropic/")):
        return ("litellm", spec) if low.startswith("anthropic/") else ("anthropic", spec)
    if low.startswith(("gpt-", "o1", "o3", "o4", "chatgpt")):
        return "openai", spec
    if low.startswith("gemini"):
        return "gemini", spec
    if low.startswith("deepseek"):
        return "deepseek", spec
    if low.startswith("llama") or low.startswith("mixtral"):
        return "groq", spec
    if low.startswith("openrouter/"):
        return "litellm", spec
    return "litellm", spec


@dataclass
class LLMResponse:
    text: str
    provider: str
    model: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    cost_known: bool = True
    latency_ms: float = 0.0
    attempts: int = 1
    finish_reason: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


class ModelRouter:
    """Ordered fallback chain over one or more models."""

    def __init__(
        self,
        models: list[str] | None = None,
        *,
        max_tokens: int = 2048,
        temperature: float = 0.2,
        timeout: float = 90.0,
        max_retries: int = 2,
        cost_limit_usd: float | None = None,
        trace_path: str | Path | None = None,
        http_post: Callable[[str, dict[str, str], dict[str, Any], float], dict[str, Any]] | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        if models is None:
            models = auto_chain()
        if not models:
            raise LLMError(
                "no LLM provider configured. Set a key (OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, "
                "OPENROUTER_API_KEY, GROQ_API_KEY, DEEPSEEK_API_KEY, ...) or pass --model provider:model"
            )
        self.chain = [parse_model_spec(m) for m in models]
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.timeout = timeout
        self.max_retries = max_retries
        self.cost_limit_usd = cost_limit_usd
        self.trace_path = Path(trace_path) if trace_path else None
        self._http_post = http_post or _urllib_post
        self.env = env or dict(os.environ)
        self.total_cost_usd = 0.0
        self.total_prompt_tokens = 0
        self.total_completion_tokens = 0
        self.calls = 0
        if self.trace_path:
            self.trace_path.parent.mkdir(parents=True, exist_ok=True)

    # --- tracing ------------------------------------------------------------

    def _trace(self, event: dict[str, Any]) -> None:
        if not self.trace_path:
            return
        record = {"ts": datetime.now(timezone.utc).isoformat(), **event}
        with self.trace_path.open("a") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")

    # --- public API ---------------------------------------------------------

    def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        response_format: str | None = None,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> LLMResponse:
        if self.cost_limit_usd is not None and self.total_cost_usd >= self.cost_limit_usd:
            raise CostLimitExceeded(f"cost limit ${self.cost_limit_usd:.2f} reached (spent ${self.total_cost_usd:.4f})")
        errors: list[str] = []
        attempts = 0
        for provider, model in self.chain:
            spec = PROVIDERS.get(provider)
            if spec is None:
                errors.append(f"{provider}: unknown provider")
                continue
            for attempt in range(self.max_retries + 1):
                attempts += 1
                started = time.monotonic()
                try:
                    raw, text, tool_calls, usage, finish = self._call_provider(
                        spec, model, messages, tools, response_format, max_tokens or self.max_tokens,
                        self.temperature if temperature is None else temperature,
                    )
                    latency = (time.monotonic() - started) * 1000
                    cost, known = estimate_cost(model, usage[0], usage[1])
                    self.total_cost_usd += cost
                    self.total_prompt_tokens += usage[0]
                    self.total_completion_tokens += usage[1]
                    self.calls += 1
                    resp = LLMResponse(
                        text=text,
                        provider=provider,
                        model=model,
                        tool_calls=tool_calls,
                        prompt_tokens=usage[0],
                        completion_tokens=usage[1],
                        cost_usd=cost,
                        cost_known=known,
                        latency_ms=round(latency, 1),
                        attempts=attempts,
                        finish_reason=finish,
                        raw=raw,
                    )
                    self._trace(
                        {
                            "event": "llm_call",
                            "status": "ok",
                            "provider": provider,
                            "model": model,
                            "latency_ms": resp.latency_ms,
                            "prompt_tokens": usage[0],
                            "completion_tokens": usage[1],
                            "cost_usd": cost,
                            "attempt": attempt + 1,
                            "messages": [_trim_message(m) for m in messages],
                            "response_text": redact_text(text, 2000),
                            "tool_calls": tool_calls,
                            "finish_reason": finish,
                        }
                    )
                    return resp
                except _RetryableError as exc:
                    retry_after = getattr(exc, "retry_after", None)
                    delay = min(retry_after if retry_after else 0.5 * (2**attempt), 8.0)
                    errors.append(f"{provider}:{model} attempt {attempt + 1}: {exc}")
                    self._trace({"event": "llm_call", "status": "retry", "provider": provider, "model": model, "error": str(exc)[:500], "attempt": attempt + 1})
                    if attempt < self.max_retries:
                        time.sleep(delay)
                except _FatalProviderError as exc:
                    errors.append(f"{provider}:{model}: {exc}")
                    self._trace({"event": "llm_call", "status": "error", "provider": provider, "model": model, "error": str(exc)[:500], "attempt": attempt + 1})
                    break
        self._trace({"event": "llm_call", "status": "failed_all", "errors": errors})
        raise LLMError("all models failed: " + " | ".join(errors[-4:]))

    def complete_json(
        self,
        messages: list[dict[str, Any]],
        *,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> tuple[dict[str, Any], LLMResponse]:
        resp = self.complete(messages, response_format="json", max_tokens=max_tokens, temperature=temperature)
        parsed = extract_json(resp.text)
        if parsed is None:
            raise LLMFormatError(f"model {resp.model} did not return valid JSON: {resp.text[:300]!r}")
        return parsed, resp

    # --- provider dispatch --------------------------------------------------

    def _call_provider(self, spec, model, messages, tools, response_format, max_tokens, temperature):
        if spec.kind == "openai":
            return self._call_openai(spec, model, messages, tools, response_format, max_tokens, temperature)
        if spec.kind == "anthropic":
            return self._call_anthropic(spec, model, messages, tools, response_format, max_tokens, temperature)
        if spec.kind == "gemini":
            return self._call_gemini(spec, model, messages, tools, response_format, max_tokens, temperature)
        if spec.kind == "litellm":
            return self._call_litellm(model, messages, tools, response_format, max_tokens, temperature)
        raise _FatalProviderError(f"unsupported provider kind {spec.kind}")

    def _key(self, spec: ProviderSpec) -> str:
        for k in spec.env_keys:
            v = self.env.get(k)
            if v:
                return v
        return ""

    def _post(self, url: str, headers: dict[str, str], body: dict[str, Any], provider: str) -> dict[str, Any]:
        try:
            return self._http_post(url, headers, body, self.timeout)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read(1000).decode("utf-8", errors="replace")
            except Exception:
                pass
            if exc.code in (429, 500, 502, 503, 504, 529):
                err = _RetryableError(f"HTTP {exc.code}: {detail[:300]}")
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    err.retry_after = min(float(retry_after), 8.0) if retry_after else None
                except ValueError:
                    pass
                raise err from exc
            raise _FatalProviderError(f"HTTP {exc.code}: {redact_text(detail, 300)}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise _RetryableError(f"network error: {exc}") from exc

    def _call_openai(self, spec, model, messages, tools, response_format, max_tokens, temperature):
        base = (self.env.get("OPENAI_BASE_URL") if spec.name == "openai" else None) or spec.base_url
        if spec.name == "ollama":
            base = self.env.get("OLLAMA_BASE_URL", spec.base_url).rstrip("/")
            if not base.endswith("/v1"):
                base += "/v1"
        key = self._key(spec)
        if not spec.local and not key:
            raise _FatalProviderError(f"{spec.name}: missing API key ({'/'.join(spec.env_keys)})")
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        headers.update(spec.extra_headers)
        body: dict[str, Any] = {"model": model, "messages": _to_openai_messages(messages), "max_tokens": max_tokens, "temperature": temperature}
        if tools:
            body["tools"] = tools
        if response_format == "json":
            body["response_format"] = {"type": "json_object"}
        try:
            data = self._post(f"{base.rstrip('/')}/chat/completions", headers, body, spec.name)
        except _FatalProviderError as exc:
            if response_format == "json" and "response_format" in str(exc):
                body.pop("response_format", None)
                data = self._post(f"{base.rstrip('/')}/chat/completions", headers, body, spec.name)
            else:
                raise
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        text = msg.get("content") or ""
        if isinstance(text, list):
            text = "".join(p.get("text", "") for p in text if isinstance(p, dict))
        tool_calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            args = fn.get("arguments")
            tool_calls.append({"id": tc.get("id") or f"call_{len(tool_calls)}", "name": fn.get("name", ""), "arguments": _parse_args(args)})
        usage = data.get("usage") or {}
        return (
            data,
            text,
            tool_calls,
            (int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)),
            choice.get("finish_reason", ""),
        )

    def _call_anthropic(self, spec, model, messages, tools, response_format, max_tokens, temperature):
        key = self._key(spec)
        if not key:
            raise _FatalProviderError("anthropic: missing ANTHROPIC_API_KEY")
        system_parts = [m["content"] for m in messages if m.get("role") == "system"]
        converted = _to_anthropic_messages(messages)
        body: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "messages": converted,  # no temperature: current Claude models refuse requests that set it
        }
        if re.match(r"claude-(?:opus|sonnet|haiku|fable)-5", model):
            # These models think before they answer, and thinking counts against max_tokens.
            body["output_config"] = {"effort": "low" if max_tokens < 2048 else "medium"}
        if system_parts:
            body["system"] = "\n\n".join(str(s) for s in system_parts)
        if tools:
            body["tools"] = [
                {"name": t["function"]["name"], "description": t["function"].get("description", ""), "input_schema": t["function"].get("parameters", {"type": "object", "properties": {}})}
                for t in tools
            ]
        if response_format == "json":
            body["system"] = (body.get("system", "") + "\nReturn ONLY a valid JSON object.").strip()
        data = self._post(f"{spec.base_url.rstrip('/')}/v1/messages", {"Content-Type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"}, body, "anthropic")
        if data.get("stop_reason") == "refusal":
            raise _FatalProviderError(f"anthropic: {model} declined this request")
        texts, tool_calls = [], []
        for block in data.get("content") or []:
            if block.get("type") == "text":
                texts.append(block.get("text", ""))
            elif block.get("type") == "tool_use":
                tool_calls.append({"id": block.get("id") or f"call_{len(tool_calls)}", "name": block.get("name", ""), "arguments": block.get("input") or {}})
        usage = data.get("usage") or {}
        return (
            data,
            "".join(texts),
            tool_calls,
            (int(usage.get("input_tokens") or 0), int(usage.get("output_tokens") or 0)),
            data.get("stop_reason", ""),
        )

    def _call_gemini(self, spec, model, messages, tools, response_format, max_tokens, temperature):
        key = self._key(spec)
        if not key:
            raise _FatalProviderError("gemini: missing GEMINI_API_KEY")
        system_parts = [str(m["content"]) for m in messages if m.get("role") == "system"]
        contents = _to_gemini_contents(messages)
        body: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {"maxOutputTokens": max_tokens, "temperature": temperature},
        }
        if system_parts:
            body["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        if response_format == "json":
            body["generationConfig"]["responseMimeType"] = "application/json"
        if tools:
            decls = []
            for t in tools:
                fn = t["function"]
                params = _gemini_schema(fn.get("parameters") or {"type": "object", "properties": {}})
                decls.append({"name": fn["name"], "description": fn.get("description", ""), "parameters": params})
            body["tools"] = [{"functionDeclarations": decls}]
        url = f"{spec.base_url.rstrip('/')}/v1beta/models/{model}:generateContent?key={key}"
        data = self._post(url, {"Content-Type": "application/json"}, body, "gemini")
        cand = (data.get("candidates") or [{}])[0]
        parts = (cand.get("content") or {}).get("parts") or []
        texts, tool_calls = [], []
        for p in parts:
            if "text" in p:
                texts.append(p["text"])
            elif "functionCall" in p:
                fc = p["functionCall"]
                tool_calls.append({"id": f"call_{len(tool_calls)}", "name": fc.get("name", ""), "arguments": fc.get("args") or {}})
        meta = data.get("usageMetadata") or {}
        return (
            data,
            "".join(texts),
            tool_calls,
            (int(meta.get("promptTokenCount") or 0), int(meta.get("candidatesTokenCount") or 0)),
            cand.get("finishReason", ""),
        )

    def _call_litellm(self, model, messages, tools, response_format, max_tokens, temperature):
        try:
            import litellm  # type: ignore
        except ImportError as exc:
            raise _FatalProviderError(
                "litellm is not installed (pip install 'omnibughunter[llm]') — or use provider:model directly"
            ) from exc
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": _to_openai_messages(messages),
            "max_tokens": max_tokens,
            "temperature": temperature,
            "timeout": self.timeout,
            "num_retries": 0,
        }
        if tools:
            kwargs["tools"] = tools
        if response_format == "json":
            kwargs["response_format"] = {"type": "json_object"}
        try:
            resp = litellm.completion(**kwargs)
        except Exception as exc:
            status = getattr(exc, "status_code", None)
            if status in (429, 500, 502, 503, 504):
                raise _RetryableError(str(exc)[:300]) from exc
            raise _FatalProviderError(str(exc)[:300]) from exc
        data = resp.model_dump() if hasattr(resp, "model_dump") else dict(resp)
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        text = msg.get("content") or ""
        tool_calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            tool_calls.append({"id": tc.get("id") or f"call_{len(tool_calls)}", "name": fn.get("name", ""), "arguments": _parse_args(fn.get("arguments"))})
        usage = data.get("usage") or {}
        return (
            data,
            text,
            tool_calls,
            (int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)),
            choice.get("finish_reason", ""),
        )


class _RetryableError(Exception):
    retry_after: float | None = None


class _FatalProviderError(Exception):
    pass


def _urllib_post(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float) -> dict[str, Any]:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def _parse_args(args: Any) -> dict[str, Any]:
    if isinstance(args, dict):
        return args
    if isinstance(args, str) and args.strip():
        try:
            parsed = json.loads(args)
            return parsed if isinstance(parsed, dict) else {"value": parsed}
        except ValueError:
            return {"_raw": args}
    return {}


def _to_openai_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for m in messages:
        role = m.get("role")
        if role == "assistant" and m.get("tool_calls"):
            out.append({"role": "assistant", "content": m.get("content") or None, "tool_calls": m["tool_calls"]})
        elif role == "tool":
            out.append({"role": "tool", "tool_call_id": m.get("tool_call_id", ""), "content": str(m.get("content", ""))})
        else:
            out.append({"role": role, "content": m.get("content", "")})
    return out


def _to_anthropic_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages:
        role = m.get("role")
        if role == "system":
            continue
        if role == "assistant" and m.get("provider_content"):
            out.append({"role": "assistant", "content": m["provider_content"]})
        elif role == "assistant" and m.get("tool_calls"):
            blocks = []
            if m.get("content"):
                blocks.append({"type": "text", "text": m["content"]})
            for tc in m["tool_calls"]:
                fn = tc.get("function") or {}
                blocks.append({"type": "tool_use", "id": tc.get("id", "call"), "name": fn.get("name", ""), "input": _parse_args(fn.get("arguments"))})
            out.append({"role": "assistant", "content": blocks})
        elif role == "tool":
            block = {"type": "tool_result", "tool_use_id": m.get("tool_call_id", ""), "content": str(m.get("content", ""))}
            if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                out[-1]["content"].append(block)
            else:
                out.append({"role": "user", "content": [block]})
        else:
            out.append({"role": "user" if role == "user" else "assistant", "content": str(m.get("content", ""))})
    return out


def _to_gemini_contents(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    contents: list[dict[str, Any]] = []
    for m in messages:
        role = m.get("role")
        if role == "system":
            continue
        if role == "assistant" and m.get("tool_calls"):
            parts = []
            if m.get("content"):
                parts.append({"text": m["content"]})
            for tc in m["tool_calls"]:
                fn = tc.get("function") or {}
                parts.append({"functionCall": {"name": fn.get("name", ""), "args": _parse_args(fn.get("arguments"))}})
            contents.append({"role": "model", "parts": parts})
        elif role == "tool":
            resp = m.get("content", "")
            try:
                resp_obj = json.loads(resp) if isinstance(resp, str) else resp
                if not isinstance(resp_obj, dict):
                    resp_obj = {"result": resp_obj}
            except ValueError:
                resp_obj = {"result": str(resp)}
            contents.append({"role": "user", "parts": [{"functionResponse": {"name": m.get("name", "tool"), "response": resp_obj}}]})
        else:
            contents.append({"role": "user" if role == "user" else "model", "parts": [{"text": str(m.get("content", ""))}]})
    # merge consecutive same-role entries
    merged: list[dict[str, Any]] = []
    for c in contents:
        if merged and merged[-1]["role"] == c["role"]:
            merged[-1]["parts"].extend(c["parts"])
        else:
            merged.append({"role": c["role"], "parts": list(c["parts"])})
    return merged


def _gemini_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Gemini accepts an OpenAPI subset: strip unsupported JSON-schema keywords."""
    allowed = {"type", "description", "properties", "required", "items", "enum", "nullable"}
    out: dict[str, Any] = {}
    for k, v in schema.items():
        if k not in allowed:
            continue
        if k == "type" and isinstance(v, str):
            out[k] = "OBJECT" if v == "object" else "ARRAY" if v == "array" else "STRING" if v == "string" else "INTEGER" if v == "integer" else "NUMBER" if v == "number" else "BOOLEAN" if v == "boolean" else v
        elif k == "properties" and isinstance(v, dict):
            out[k] = {pk: _gemini_schema(pv) for pk, pv in v.items()}
        elif k == "items" and isinstance(v, dict):
            out[k] = _gemini_schema(v)
        else:
            out[k] = v
    return out


def auto_chain() -> list[str]:
    chain = []
    for name in ("openai", "anthropic", "gemini", "openrouter", "groq", "deepseek", "mistral", "together", "xai", "fireworks"):
        spec = PROVIDERS[name]
        if provider_available(spec):
            chain.append(f"{name}:{spec.default_model}")
    return chain


def extract_json(text: str) -> dict[str, Any] | None:
    """Pull the first JSON object out of model output (handles ```json fences)."""
    if not text:
        return None
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", cleaned, re.S)
    if fence:
        cleaned = fence.group(1).strip()
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        pass
    start = cleaned.find("{")
    if start < 0:
        return None
    depth = 0
    in_str = False
    escape = False
    for i in range(start, len(cleaned)):
        ch = cleaned[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(cleaned[start : i + 1])
                        return obj if isinstance(obj, dict) else None
                    except ValueError:
                        return None
    return None


def _trim_message(m: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in m.items() if k != "provider_content"}
    if isinstance(out.get("content"), str) and len(out["content"]) > 4000:
        out["content"] = out["content"][:4000] + "... <trimmed>"
    return out
