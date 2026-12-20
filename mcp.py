"""Minimal stdlib stdio JSON-RPC MCP server exposing ONLY safe read-only OmniBugHunter tools."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .ai.prompts import get_skill, list_skills, route_skills
from .evals import run_eval
from .scope import ScopeGuard, ScopePolicy, ScopeViolation
from .store import FindingsStore

READ_ONLY_TOOLS: list[dict[str, Any]] = [
    {
        "name": "scope_check",
        "description": "Verify whether a URL is permitted by a scope.json file (no network request sent).",
        "inputSchema": {
            "type": "object",
            "properties": {"scope_path": {"type": "string"}, "url": {"type": "string"}},
            "required": ["scope_path", "url"],
        },
    },
    {
        "name": "list_skills",
        "description": "List bundled defensive AppSec review skills, optionally filtered by domain or tag.",
        "inputSchema": {
            "type": "object",
            "properties": {"domain": {"type": "string"}, "tag": {"type": "string"}},
        },
    },
    {
        "name": "get_skill",
        "description": "Retrieve full markdown content and metadata for a single skill by name.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
    {
        "name": "route_skills",
        "description": "Recommend top matching defensive review skills for a natural-language topic.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
            "required": ["query"],
        },
    },
    {
        "name": "list_findings",
        "description": "Read findings and root-cause duplicate clusters from a local findings JSON file.",
        "inputSchema": {
            "type": "object",
            "properties": {"findings_path": {"type": "string"}},
            "required": ["findings_path"],
        },
    },
    {
        "name": "summarize_report",
        "description": "Summarize severity counts and duplicate clusters for a local findings JSON file.",
        "inputSchema": {
            "type": "object",
            "properties": {"findings_path": {"type": "string"}},
            "required": ["findings_path"],
        },
    },
    {
        "name": "run_eval",
        "description": "Run the offline golden evaluation suite against the bundled 127.0.0.1 OmniLab fixture.",
        "inputSchema": {
            "type": "object",
            "properties": {"safe_only": {"type": "boolean"}},
        },
    },
]

ALLOWED_TOOL_NAMES = frozenset(t["name"] for t in READ_ONLY_TOOLS)


def dispatch_tool(name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    """Execute a safe read-only MCP tool; rejects unknown or non-allowlisted tools."""
    if name not in ALLOWED_TOOL_NAMES:
        raise ValueError(f"tool not allowed or unknown: {name!r}")
    a = args or {}
    if name == "scope_check":
        policy = ScopePolicy.load(a["scope_path"])
        try:
            ScopeGuard(policy, active=False).check(a["url"])
            return {"allowed": True, "url": a["url"]}
        except (ScopeViolation, ValueError) as exc:
            return {"allowed": False, "url": a["url"], "reason": str(exc)}
    if name == "list_skills":
        items = list_skills(domain=a.get("domain") or None, tag=a.get("tag") or None)
        return {
            "count": len(items),
            "skills": [{"name": s.name, "domain": s.domain, "description": s.description, "cwe": s.cwe, "owasp": s.owasp} for s in items],
        }
    if name == "get_skill":
        s = get_skill(a["name"])
        return {"name": s.name, "domain": s.domain, "description": s.description, "cwe": s.cwe, "owasp": s.owasp, "content": s.to_markdown()}
    if name == "route_skills":
        limit = int(a.get("limit") or 5)
        items = route_skills(a["query"], limit=limit)
        return {"matches": [{"name": s.name, "domain": s.domain, "description": s.description} for s in items]}
    if name == "list_findings":
        store = FindingsStore(Path(a["findings_path"]))
        return {"count": len(store), "findings": [f.to_dict() for f in store.all()]}
    if name == "summarize_report":
        store = FindingsStore(Path(a["findings_path"]))
        by_sev: dict[str, int] = {}
        for f in store.all():
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        return {
            "total": len(store),
            "by_severity": by_sev,
            "duplicate_clusters": len(store.cluster_duplicates()),
        }
    if name == "run_eval":
        report = run_eval(active=not bool(a.get("safe_only", False)))
        return report["scanner"]
    raise ValueError(f"unhandled tool: {name!r}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 MCP message; returns None for notifications."""
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "omnibughunter-readonly-mcp", "version": __version__},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": READ_ONLY_TOOLS}}
    if method == "tools/call":
        try:
            result = dispatch_tool(params.get("name", ""), params.get("arguments") or {})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
