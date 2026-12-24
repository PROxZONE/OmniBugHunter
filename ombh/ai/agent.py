"""Autonomous hunting agent: plan -> tool call -> observe, with step/cost limits and full traces."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ..store import FindingsStore
from .prompts import load_playbook, load_prompt
from .providers import CostLimitExceeded, LLMError, ModelRouter
from .tools import TOOL_SCHEMAS, ToolRegistry, assistant_tool_call_message


@dataclass
class AgentRun:
    summary: str = ""
    stop_reason: str = ""
    steps: int = 0
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    model: str = ""
    cost_usd: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    findings_added: int = 0
    untested: list[str] = field(default_factory=list)
    trace_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


DEFAULT_PLAYBOOKS = ("business-logic", "authz", "injection", "auth", "api", "servers")


class HunterAgent:
    def __init__(
        self,
        router: ModelRouter,
        ctx,
        store: FindingsStore,
        *,
        max_steps: int = 10,
        max_cost_usd: float = 1.0,
        approval_fn: Callable[[str, str, dict[str, Any]], bool] | None = None,
        objective: str | None = None,
        playbooks: list[str] | None = None,
        trace_dir: str | Path | None = None,
        log: Callable[[str], None] = lambda m: None,
    ) -> None:
        self.router = router
        self.ctx = ctx
        self.store = store
        self.max_steps = max_steps
        self.max_cost_usd = max_cost_usd
        self.approval_fn = approval_fn
        self.objective = objective or "Find as many confirmed, reportable vulnerabilities as possible in the in-scope target."
        self.playbooks = playbooks if playbooks is not None else list(DEFAULT_PLAYBOOKS)
        if ctx.guard.limits.government and playbooks is None:
            self.playbooks.insert(0, "government")
        self.log = log
        self.tools = ToolRegistry(ctx, store, source_label=f"ai:{router.chain[0][1]}")
        self.trace_path: Path | None = None
        if trace_dir:
            tdir = Path(trace_dir)
            tdir.mkdir(parents=True, exist_ok=True)
            self.trace_path = tdir / f"agent-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.jsonl"
            self.router.trace_path = self.trace_path

    def _trace(self, event: dict[str, Any]) -> None:
        if not self.trace_path:
            return
        with self.trace_path.open("a") as fh:
            fh.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), **event}, ensure_ascii=False, default=str) + "\n")

    def _system_prompt(self) -> str:
        template = load_prompt("planner")
        books = []
        for name in self.playbooks:
            try:
                pb = load_playbook(name)
                books.append(f"## Playbook: {pb.name} (v{pb.version})\n{pb.body}")
            except FileNotFoundError:
                continue
        scope = self.ctx.guard.policy
        return template.render(
            engagement=scope.engagement,
            target=self.ctx.base_url,
            authorization_note=scope.authorization_note,
            identities=", ".join(sorted(scope.identities.keys())) or "(none configured)",
            recipe_keys=", ".join(sorted(self.ctx.recipe.keys())) or "(none)",
            max_steps=self.max_steps,
            playbooks="\n\n".join(books) if books else "(no playbooks loaded)",
        )

    def _user_prompt(self) -> str:
        eps = [
            {"method": e.method, "url": e.url, "params": e.params, "source": e.source}
            for e in self.ctx.discovery.endpoints[:60]
        ]
        state = {
            "objective": self.objective,
            "pages": self.ctx.discovery.pages[:20],
            "endpoints": eps,
            "recipe": self.ctx.recipe,
            "existing_findings": [
                {"title": f.title, "bug_class": f.bug_class, "severity": f.severity, "url": f.url}
                for f in self.store.all()[:40]
            ],
        }
        return "Engagement state (JSON):\n" + json.dumps(state, ensure_ascii=False, default=str)[:12000]

    def run(self) -> AgentRun:
        run = AgentRun(trace_path=str(self.trace_path or ""))
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self._system_prompt()},
            {"role": "user", "content": self._user_prompt()},
        ]
        self._trace({"event": "agent_start", "model_chain": [f"{p}:{m}" for p, m in self.router.chain], "objective": self.objective})
        before = len(self.store)
        failures: dict[str, int] = {}
        try:
            for step in range(1, self.max_steps + 1):
                if self.router.total_cost_usd >= self.max_cost_usd:
                    run.stop_reason = "cost_limit"
                    break
                messages = _compact_messages(messages)
                try:
                    resp = self.router.complete(messages, tools=TOOL_SCHEMAS)
                except CostLimitExceeded:
                    run.stop_reason = "cost_limit"
                    break
                except LLMError as exc:
                    run.stop_reason = f"llm_error: {exc}"
                    break
                except Exception as exc:  # keep the run traceable instead of crashing
                    run.stop_reason = f"llm_error: {type(exc).__name__}: {exc}"
                    self._trace({"event": "agent_error", "step": step, "error": f"{type(exc).__name__}: {exc}"})
                    break
                run.steps = step
                run.model = f"{resp.provider}:{resp.model}"
                run.cost_usd = self.router.total_cost_usd
                run.prompt_tokens = self.router.total_prompt_tokens
                run.completion_tokens = self.router.total_completion_tokens
                self._trace({"event": "assistant", "step": step, "model": resp.model, "text": resp.text, "tool_calls": resp.tool_calls, "usage": {"prompt": resp.prompt_tokens, "completion": resp.completion_tokens, "cost_usd": resp.cost_usd}})
                if resp.tool_calls:
                    messages.append(assistant_tool_call_message(resp))
                    finished = False
                    for tc in resp.tool_calls:
                        signature = tc["name"] + ":" + json.dumps(tc["arguments"], sort_keys=True, default=str)
                        if failures.get(signature, 0) >= 2:
                            result = {"error": f"repeated failing call blocked for {tc['name']}; read the previous error, change the arguments or use another tool"}
                            self._trace({"event": "tool_retry_blocked", "step": step, "name": tc["name"], "arguments": tc["arguments"]})
                        else:
                            result = self.tools.execute(tc["name"], tc["arguments"], self.approval_fn)
                            if isinstance(result, dict) and result.get("error"):
                                failures[signature] = failures.get(signature, 0) + 1
                            else:
                                failures.pop(signature, None)
                        run.tool_calls.append({"step": step, "name": tc["name"], "arguments": tc["arguments"], "result": _clip(result)})
                        self._trace({"event": "tool_result", "step": step, "name": tc["name"], "arguments": tc["arguments"], "result": _clip(result)})
                        self.log(f"[agent step {step}] {tc['name']} -> {_brief(result)}")
                        messages.append({"role": "tool", "tool_call_id": tc["id"], "name": tc["name"], "content": json.dumps(result, ensure_ascii=False, default=str)[:6000]})
                        if tc["name"] == "finish" and result.get("finished"):
                            run.summary = result.get("summary", "")
                            run.untested = result.get("untested", [])
                            finished = True
                    if finished:
                        run.stop_reason = "finished"
                        break
                else:
                    run.summary = resp.text.strip()
                    run.stop_reason = "model_final"
                    break
            else:
                run.stop_reason = "max_steps"
        finally:
            run.findings_added = max(0, len(self.store) - before)
            run.cost_usd = self.router.total_cost_usd
            self.store.save()
            self._trace({"event": "agent_end", "summary": run.summary, "stop_reason": run.stop_reason, "steps": run.steps, "cost_usd": run.cost_usd, "findings_added": run.findings_added})
        return run


def _clip(result: Any, limit: int = 2000) -> Any:
    text = json.dumps(result, ensure_ascii=False, default=str)
    if len(text) <= limit:
        return result
    return {"_truncated": text[:limit] + "...", "_original_chars": len(text)}


def _compact_messages(messages: list[dict[str, Any]], max_messages: int = 30) -> list[dict[str, Any]]:
    if len(messages) <= max_messages:
        return messages
    head = messages[:2]
    tail = messages[-(max_messages - 3):]
    while tail and tail[0].get("role") == "tool":
        tail = tail[1:]
    if not tail:
        tail = messages[-(max_messages - 3):]
    # The provider's own copy of an answer is only valid with the full history before it.
    tail = [{k: v for k, v in m.items() if k != "provider_content"} for m in tail]
    note = {"role": "user", "content": "(Earlier steps were trimmed to save context. Call list_findings for stored findings if needed.)"}
    return head + [note] + tail


def _brief(result: dict[str, Any]) -> str:
    if result.get("error"):
        return f"error: {result['error'][:120]}"
    if "findings" in result:
        return f"{len(result['findings'])} finding(s)"
    if "results" in result:
        parts = []
        for r in result["results"]:
            if r.get("error"):
                parts.append(f"{r['check']}: error")
            else:
                parts.append(f"{r['check']}: {len(r.get('findings', []))}")
        return "; ".join(parts)
    if "checks" in result:
        return f"{len(result['checks'])} checks"
    if "matches" in result:
        return f"{len(result['matches'])} payload match(es)"
    if "categories" in result:
        return f"{len(result['categories'])} payload categories"
    if "status" in result:
        return f"HTTP {result['status']} ({len(result.get('body', ''))} bytes)"
    if "stored" in result:
        return f"stored={result['stored']} id={result.get('id')}"
    if "endpoints" in result:
        return f"{len(result['endpoints'])} endpoints"
    return list(result)[:3].__str__()
