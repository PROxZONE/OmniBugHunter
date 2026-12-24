"""Typed tool schemas for the hunting agent, with risk levels and approval gating."""

from __future__ import annotations

import json
from typing import Any, Callable

from .. import payloads as payload_lib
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
        "list_checks",
        "List every deterministic security check available to run_check/run_checks, with its risk level, bug class and description. Safe, read-only.",
        {},
    ),
    _fn(
        "run_check",
        "Run one deterministic security check by name (use list_checks to see all names) and store its findings. Risk: active.",
        {"check": {"type": "string", "description": "Check name from list_checks."}},
        ["check"],
    ),
    _fn(
        "run_checks",
        "Run several deterministic security checks in one call; a failing check is reported without stopping the others. Risk: active.",
        {
            "checks": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Check names from list_checks.",
            }
        },
        ["checks"],
    ),
    _fn(
        "search_payloads",
        "Search the bundled PayloadsAllTheThings payload library by keyword and/or category. With no arguments, returns available categories and counts. Safe, read-only.",
        {
            "query": {"type": "string", "description": "Substring to match inside payloads (case-insensitive)."},
            "category": {"type": "string", "description": "Payload category key, e.g. sqli.error."},
            "limit": {"type": "integer", "description": "Maximum matches to return (default 20)"},
        },
    ),
    _fn(
        "list_findings",
        "List findings recorded so far in this engagement, optionally filtered by severity. Safe, read-only.",
        {
            "limit": {"type": "integer", "description": "Maximum findings to return (default 40)"},
            "severity": {"type": "string", "enum": SEVERITY_ORDER},
        },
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
    "list_checks": "safe",
    "run_check": "active",
    "run_checks": "active",
    "search_payloads": "safe",
    "list_findings": "safe",
    "create_finding": "safe",
    "finish": "safe",
}

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

_SCHEMA_BY_NAME: dict[str, dict[str, Any]] = {t["function"]["name"]: t["function"]["parameters"] for t in TOOL_SCHEMAS}


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    return True


def _validate_value(field: str, value: Any, spec: dict[str, Any]) -> None:
    expected = spec.get("type")
    if expected and not _type_ok(value, expected):
        raise ToolError(f"argument {field!r} must be {expected}, got {type(value).__name__}")
    enum = spec.get("enum")
    if enum is not None:
        if value not in enum and not (isinstance(value, str) and value.upper() in {str(e).upper() for e in enum}):
            raise ToolError(f"argument {field!r} must be one of {enum}, got {value!r}")
    if expected == "array" and isinstance(spec.get("items"), dict):
        for i, item in enumerate(value):
            _validate_value(f"{field}[{i}]", item, spec["items"])
    if expected == "object":
        extra_spec = spec.get("additionalProperties")
        if isinstance(extra_spec, dict):
            for key, item in value.items():
                _validate_value(f"{field}.{key}", item, extra_spec)


def validate_args(name: str, args: dict[str, Any]) -> None:
    schema = _SCHEMA_BY_NAME.get(name)
    if schema is None:
        raise ToolError(f"unknown tool {name!r}; available: {sorted(TOOL_RISK)}")
    props = schema.get("properties", {})
    missing = [key for key in schema.get("required", []) if key not in args or args[key] is None]
    if missing:
        raise ToolError(f"missing required argument(s): {', '.join(missing)}; expected properties: {sorted(props)}")
    unexpected = [key for key in args if key not in props]
    if unexpected:
        raise ToolError(f"unexpected argument(s): {', '.join(unexpected)}; allowed: {sorted(props)}")
    for key, value in args.items():
        if value is None:
            continue
        _validate_value(key, value, props[key])


def _ensure_scanner_loaded() -> None:
    from ..scanner import engine as _engine  # noqa: F401  (registers all checks)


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
            return {"error": f"unknown tool {name!r}; available: {sorted(TOOL_RISK)}"}
        try:
            validate_args(name, args)
        except ToolError as exc:
            self.audit.append({"tool": name, "risk": TOOL_RISK.get(name, "active"), "args": args, "approved": False, "validation_error": str(exc)})
            return {"error": f"invalid arguments for {name}: {exc}"}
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
            limit = max(1, min(int(args.get("limit") or 60), 200))
            eps = self.ctx.discovery.endpoints[:limit]
            return {
                "base_url": self.ctx.base_url,
                "pages": self.ctx.discovery.pages[:30],
                "endpoints": [{"method": e.method, "url": e.url, "params": e.params, "source": e.source} for e in eps],
                "identities": sorted(self.ctx.guard.policy.identities.keys()),
                "recipe_sections": sorted(self.ctx.recipe.keys()),
            }
        if name == "http_probe":
            if args["method"].upper() not in ("GET", "HEAD", "OPTIONS") and not self.ctx.guard.allows("active"):
                raise ToolError("the permission in the scope file covers reading only")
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
        if name == "list_checks":
            _ensure_scanner_loaded()
            from ..scanner.base import get_checks

            return {
                "checks": [
                    {"name": c.name, "risk": c.risk, "bug_class": c.bug_class, "description": c.description}
                    for c in get_checks(active=True, intrusive=self.ctx.intrusive)
                    if not self._missing_permission(c)
                ]
            }
        if name == "run_check":
            return self._run_checks([args["check"]])
        if name == "run_checks":
            return self._run_checks(list(dict.fromkeys(args["checks"])))
        if name == "search_payloads":
            limit = max(1, min(int(args.get("limit") or 20), 100))
            category = args.get("category")
            query = args.get("query")
            categories = payload_lib.list_categories()
            keys = [c.key for c in categories]
            if category is not None and category not in keys:
                raise ToolError(f"unknown payload category {category!r}; available: {keys}")
            if not query:
                if category:
                    items = payload_lib.get_payloads(category)
                    return {"category": category, "total": len(items), "payloads": items[:limit]}
                return {
                    "categories": [
                        {"key": c.key, "title": c.title, "count": len(c.payloads)} for c in categories
                    ]
                }
            hits = payload_lib.search(str(query))
            matches: list[dict[str, str]] = []
            for key, items in hits.items():
                if category is not None and key != category:
                    continue
                for item in items:
                    matches.append({"category": key, "payload": item})
                    if len(matches) >= limit:
                        break
                if len(matches) >= limit:
                    break
            return {"query": query, "category": category, "count": len(matches), "matches": matches}
        if name == "list_findings":
            limit = max(1, min(int(args.get("limit") or 40), 200))
            severity = args.get("severity")
            all_findings = self.store.all()
            selected = [f for f in all_findings if not severity or f.severity.lower() == str(severity).lower()]
            return {
                "total": len(all_findings),
                "findings": [
                    {
                        "id": f.id,
                        "title": f.title,
                        "severity": f.severity,
                        "bug_class": f.bug_class,
                        "url": f.url,
                        "method": f.method,
                        "parameter": f.parameter,
                        "confidence": f.confidence,
                        "source": f.source,
                        "evidence_count": len(f.evidence),
                    }
                    for f in selected[:limit]
                ],
            }
        if name == "create_finding":
            sev = str(args.get("severity", "medium")).lower()
            if sev not in SEVERITY_ORDER:
                raise ToolError(f"severity must be one of {SEVERITY_ORDER}")
            confidence = str(args.get("confidence", "likely")).lower()
            if confidence not in ("confirmed", "likely", "heuristic"):
                raise ToolError("confidence must be one of ['confirmed', 'likely', 'heuristic']")
            finding = Finding(
                title=str(args["title"])[:200],
                bug_class=str(args["bug_class"])[:120],
                severity=sev,
                url=str(args["url"])[:500],
                method=str(args.get("method", "GET")).upper()[:10],
                parameter=str(args.get("parameter", ""))[:120],
                confidence=confidence,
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

    def _missing_permission(self, check: Any) -> list[str]:
        """The agent gets no more rights than a scan with the same scope file."""
        needs = check.needs if check.risk == "safe" else ("active", *check.needs)
        return [need for need in needs if not self.ctx.guard.allows(need)]

    def _run_checks(self, names: list[str]) -> dict[str, Any]:
        _ensure_scanner_loaded()
        from ..scanner.base import get_checks, all_check_names

        available = all_check_names()
        unknown = [name for name in names if name not in available]
        if unknown:
            raise ToolError(f"unknown check(s) {unknown}; available: {available}")
        by_name = {c.name: c for c in get_checks(active=True, intrusive=self.ctx.intrusive)}
        out: list[dict[str, Any]] = []
        for check_name in names:
            check = by_name.get(check_name)
            if check is None:
                out.append({"check": check_name, "error": f"check {check_name!r} can change data and needs a hunt started with --intrusive"})
                continue
            missing = self._missing_permission(check)
            if missing:
                out.append({"check": check_name, "error": f"the permission in the scope file does not cover: {', '.join(missing)}"})
                continue
            try:
                found = check.run(self.ctx) or []
            except Exception as exc:
                out.append({"check": check_name, "error": f"{type(exc).__name__}: {exc}"})
                continue
            for f in found:
                f.source, f.check = self.source_label, check.name
            added = self.store.extend(found)
            out.append(
                {
                    "check": check.name,
                    "findings": [
                        {
                            "title": f.title,
                            "severity": f.severity,
                            "bug_class": f.bug_class,
                            "url": f.url,
                            "parameter": f.parameter,
                            "confidence": f.confidence,
                        }
                        for f in found
                    ],
                    "new": added,
                }
            )
        return {"results": out}


def assistant_tool_call_message(resp: LLMResponse) -> dict[str, Any]:
    # Claude wants its own answer back unchanged, thinking blocks included.
    own = {"provider_content": resp.raw["content"]} if resp.provider == "anthropic" and resp.raw.get("content") else {}
    return {
        **own,
        "role": "assistant",
        "content": resp.text or "",
        "tool_calls": [
            {"id": tc["id"], "type": "function", "function": {"name": tc["name"], "arguments": json.dumps(tc["arguments"])}}
            for tc in resp.tool_calls
        ],
    }
