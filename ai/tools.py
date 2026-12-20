"""Typed tool schemas for the hunting agent, with risk levels and approval gating."""

from __future__ import annotations

import json
from typing import Any, Callable

from ..models import SEVERITY_ORDER, Finding
from ..scope import ScopeViolation
from ..store import FindingsStore
from .providers import LLMResponse


class ToolError(Exception):
    pass


def _fn(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required or [],
                "additionalProperties": False,
            },
        },
    }


TOOL_SCHEMAS: list[dict[str, Any]] = [
    _fn(
        "list_endpoints",
        "List endpoints and parameters discovered on the target so far. Safe, read-only.",
        {"limit": {"type": "integer", "description": "Maximum endpoints to return (default 60)"}},
    ),
    _fn(
        "http_probe",
        "Send one HTTP request to an in-scope URL and return status, headers and a body excerpt. Risk: active (mutating methods or large bodies require approval).",
        {
            "method": {"type": "string", "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"]},
            "url": {"type": "string", "description": "Absolute URL; must be inside the engagement scope file."},
            "identity": {"type": "string", "description": "Identity name from the scope file (e.g. alice, bob)."},
            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
            "json_body": {"type": "object"},
            "form": {"type": "object", "additionalProperties": {"type": "string"}},
        },
        ["method", "url"],
    ),
    _fn(
        "run_check",
        "Run one deterministic security check (sqli, xss, ssti, cmdi, ssrf, open_redirect, idor, jwt, auth, business_logic, headers, cookies, cors, exposed_files, graphql, openapi) and store its findings. Risk: active.",
        {"check": {"type": "string", "description": "Check name from the list."}},
        ["check"],
    ),
    _fn(
        "create_finding",
        "Record a confirmed or suspected vulnerability. Only report issues backed by evidence you observed in tool results.",
        {
            "title": {"type": "string"},
            "bug_class": {"type": "string", "description": "e.g. business_logic.price_tampering, access_control.idor, injection.sql"},
            "severity": {"type": "string", "enum": SEVERITY_ORDER},
            "url": {"type": "string"},
            "method": {"type": "string"},
            "parameter": {"type": "string"},
            "description": {"type": "string"},
            "impact": {"type": "string"},
            "remediation": {"type": "string"},
            "cwe": {"type": "string"},
            "confidence": {"type": "string", "enum": ["confirmed", "likely", "heuristic"]},
            "evidence_summary": {"type": "string", "description": "What request/response showed the issue."},
        },
        ["title", "bug_class", "severity", "url", "description"],
    ),
    _fn(
        "finish",
        "End the hunting session and summarize what was found and what remains untested.",
        {"summary": {"type": "string"}, "untested": {"type": "array", "items": {"type": "string"}}},
        ["summary"],
    ),
]

TOOL_RISK: dict[str, str] = {
    "list_endpoints": "safe",
    "http_probe": "safe",  # upgraded to active per-call for non-GET methods
    "run_check": "active",
    "create_finding": "safe",
    "finish": "safe",
}

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class ToolRegistry:
    def __init__(self, ctx, store: FindingsStore, max_body: int = 1500, source_label: str = "ai") -> None:
        self.ctx = ctx
        self.store = store
        self.max_body = max_body
        self.source_label = source_label
        self.audit: list[dict[str, Any]] = []

    def risk_of(self, name: str, args: dict[str, Any]) -> str:
        risk = TOOL_RISK.get(name, "active")
        if name == "http_probe" and str(args.get("method", "GET")).upper() in MUTATING_METHODS:
            risk = "active"
        return risk

    def execute(self, name: str, args: dict[str, Any], approval_fn: Callable[[str, str, dict[str, Any]], bool] | None = None) -> dict[str, Any]:
        if not isinstance(args, dict):
            args = {}
        if name not in TOOL_RISK:
            return {"error": f"unknown tool {name!r}"}
        risk = self.risk_of(name, args)
        approved = True
        if risk != "safe":
            approved = bool(approval_fn(name, risk, args)) if approval_fn else False
        self.audit.append({"tool": name, "risk": risk, "args": args, "approved": approved})
        if not approved:
            return {"error": f"action denied: tool {name!r} is {risk} and was not approved"}
        try:
            result = self._dispatch(name, args)
        except ToolError as exc:
            return {"error": str(exc)}
        except ScopeViolation as exc:
            return {"error": f"scope violation: {exc}"}
        except Exception as exc:
            return {"error": f"{type(exc).__name__}: {exc}"}
        return result

    def _dispatch(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "list_endpoints":
            limit = int(args.get("limit") or 60)
            eps = self.ctx.discovery.endpoints[:limit]
            return {
                "base_url": self.ctx.base_url,
                "pages": self.ctx.discovery.pages[:30],
                "endpoints": [{"method": e.method, "url": e.url, "params": e.params, "source": e.source} for e in eps],
                "identities": sorted(self.ctx.guard.policy.identities.keys()),
                "recipe_sections": sorted(self.ctx.recipe.keys()),
            }
        if name == "http_probe":
            resp = self.ctx.client.request(
                args["method"].upper(),
                args["url"],
                headers=args.get("headers"),
                json_body=args.get("json_body"),
                form=args.get("form"),
                identity=args.get("identity"),
            )
            return {
                "status": resp.status,
                "url": resp.url,
                "elapsed_ms": round(resp.elapsed_ms, 1),
                "headers": {k: v for k, v in resp.headers.items() if k in ("content-type", "location", "set-cookie", "access-control-allow-origin", "access-control-allow-credentials", "server")},
                "body": resp.body[: self.max_body],
                "error": resp.error,
            }
        if name == "run_check":
            from ..scanner.base import get_checks, all_check_names

            check_name = args["check"]
            if check_name not in all_check_names():
                raise ToolError(f"unknown check {check_name!r}; available: {all_check_names()}")
            checks = get_checks([check_name], active=True)
            out = []
            for check in checks:
                found = check.run(self.ctx) or []
                added = self.store.extend(found)
                for f in found:
                    f.source = self.source_label
                out.append({"check": check.name, "findings": [{"title": f.title, "severity": f.severity, "bug_class": f.bug_class, "url": f.url, "parameter": f.parameter, "confidence": f.confidence} for f in found], "new": added})
            return {"results": out}
        if name == "create_finding":
            sev = args.get("severity", "medium").lower()
            if sev not in SEVERITY_ORDER:
                raise ToolError(f"severity must be one of {SEVERITY_ORDER}")
            finding = Finding(
                title=str(args["title"])[:200],
                bug_class=str(args["bug_class"])[:120],
                severity=sev,
                url=str(args["url"])[:500],
                method=str(args.get("method", "GET")).upper()[:10],
                parameter=str(args.get("parameter", ""))[:120],
                confidence=args.get("confidence", "likely"),
                description=str(args.get("description", ""))[:2000],
                impact=str(args.get("impact", ""))[:1000],
                remediation=str(args.get("remediation", ""))[:1000],
                cwe=str(args.get("cwe", ""))[:30],
                source=self.source_label,
                evidence=[{"notes": str(args.get("evidence_summary", ""))[:1500]}] if args.get("evidence_summary") else [],
                tags=["ai_reported"],
            )
            added = self.store.add(finding)
            self.store.save()
            return {"stored": added, "id": finding.id}
        if name == "finish":
            return {"finished": True, "summary": args.get("summary", ""), "untested": args.get("untested", [])}
        raise ToolError(f"unhandled tool {name}")


def assistant_tool_call_message(resp: LLMResponse) -> dict[str, Any]:
    return {
        "role": "assistant",
        "content": resp.text or "",
        "tool_calls": [
            {"id": tc["id"], "type": "function", "function": {"name": tc["name"], "arguments": json.dumps(tc["arguments"])}}
            for tc in resp.tool_calls
        ],
    }
