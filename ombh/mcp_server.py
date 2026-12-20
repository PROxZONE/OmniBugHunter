"""Read-only MCP server over stdio (JSON-RPC 2.0, newline-delimited).

Exposes a small fixed tool set so other agents can query scope, findings and triage
state, or run the local golden eval, without changing anything:

* ``scope_check``      - is a URL allowed by a scope policy (no request is sent)
* ``list_findings``    - list findings from a findings JSON file
* ``summarize_report`` - severity, root-cause cluster and triage summary
* ``triage_status``    - per-finding triage and validation gate state
* ``run_eval``         - run the deterministic golden eval against the local lab fixture
* ``list_skills``      - list bundled defensive skills (optionally filtered)
* ``show_skill``       - show one defensive skill by id
* ``route_skills``     - route a free-text query to the best matching defensive skills
* ``validate_skills``  - run the zero-dependency validation gate on the skills corpus
* ``export_preview``   - preview harness export paths and statuses without writing

No tool writes to disk, sends requests to a target, or executes arbitrary commands.
Every invocation (including rejected ones) is appended to a JSONL log.
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, TextIO

from . import __version__
from .models import SEVERITY_ORDER
from .scope import ScopeGuard, ScopePolicy, ScopeViolation
from .store import FindingsStore, cluster_findings

SERVER_NAME = "omnibughunter"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
READ_ONLY_TOOLS = (
    "scope_check",
    "list_findings",
    "summarize_report",
    "triage_status",
    "run_eval",
    "list_skills",
    "show_skill",
    "route_skills",
    "validate_skills",
    "export_preview",
)
TOOL_ALLOWLIST = READ_ONLY_TOOLS
MAX_LIMIT = 500
MAX_TOOL_OUTPUT_CHARS = 100_000

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scope_check",
        "description": "Check whether a URL is inside an OmniBugHunter scope policy (targets, authorization, exclusions). Read-only: sends no request.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "URL to check"},
                "scope": {"type": "string", "description": "optional scope JSON path; defaults to the server --scope"},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_findings",
        "description": "List findings from a findings JSON file, optionally filtered by severity or bug class prefix.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "findings JSON path; defaults to the server --findings or ./findings.json"},
                "severity": {"type": "string", "enum": SEVERITY_ORDER},
                "bug_class": {"type": "string", "description": "exact bug class or prefix such as 'injection'"},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "summarize_report",
        "description": "Summarize a findings JSON file: severity counts, root-cause clusters, duplicates and triage/gate totals.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "findings JSON path; defaults to the server --findings or ./findings.json"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "triage_status",
        "description": "Report AI triage and validation-gate status per finding (gate pass/fail, failed checks, confidence).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "findings JSON path; defaults to the server --findings or ./findings.json"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "run_eval",
        "description": "Run the deterministic golden eval against the local OmniLab fixture (127.0.0.1, temporary server) and return precision, recall, controls and benchmark metrics.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "safe_only": {"type": "boolean", "description": "run passive checks only (default false: active checks too)"},
                "checks": {"type": "string", "description": "optional comma separated subset of check names"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_skills",
        "description": "List defensive skills from the bundled (or configured) playbooks corpus. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "optional domain name or slug, e.g. Auth or input-validation"},
                "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "show_skill",
        "description": "Show one defensive skill by id, including front matter and structured guidance body. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string", "description": "skill id, e.g. auth-jwt-validation"}},
            "required": ["id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "route_skills",
        "description": "Route a free-text security query to the best matching defensive skills with scores and confidence. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "natural language query, e.g. 'JWT algorithm confusion'"},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 10},
                "domain": {"type": "string", "description": "optional domain filter"},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "validate_skills",
        "description": "Run the schema, structure, duplicate, manifest, zero-dependency and safety validation gate on the skills corpus. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {"strict": {"type": "boolean", "description": "promote warnings to errors"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "export_preview",
        "description": "Preview multi-harness skill export paths, hashes and new/update/unchanged status without writing any files. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "harness": {"type": "string", "description": "comma separated harnesses: claude, codex, opencode, hermes, antigravity or all"},
                "out": {"type": "string", "description": "target project root to preview against"},
                "domain": {"type": "string", "description": "optional domain filter"},
                "ids": {"type": "string", "description": "optional comma separated skill ids"},
            },
            "required": ["harness", "out"],
            "additionalProperties": False,
        },
    },
]


class McpRpcError(Exception):
    def __init__(self, code: int, message: str, data: Any = None):
        self.code = code
        self.message = message
        self.data = data
        super().__init__(message)


class ToolInputError(Exception):
    """Invalid tool arguments (reported as JSON-RPC -32602)."""


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def default_log_path() -> Path:
    env = os.environ.get("OMBH_MCP_LOG")
    if env:
        return Path(env)
    return Path.home() / ".ombh" / "mcp-invocations.jsonl"


def _truncate(value: Any, limit: int = 200) -> Any:
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "..."
    if isinstance(value, dict):
        return {str(k): _truncate(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [_truncate(v, limit) for v in value[:20]]
    return value


def validate_arguments(schema: dict[str, Any], arguments: Any) -> dict[str, Any]:
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ToolInputError("arguments must be an object")
    props = schema.get("properties", {})
    if schema.get("additionalProperties") is False:
        extra = sorted(set(arguments) - set(props))
        if extra:
            raise ToolInputError(f"unexpected argument(s): {', '.join(extra)}")
    for key in schema.get("required", []):
        if key not in arguments:
            raise ToolInputError(f"missing required argument: {key}")
    for key, value in arguments.items():
        spec = props.get(key)
        if not spec:
            continue
        kind = spec.get("type")
        if kind == "string" and not isinstance(value, str):
            raise ToolInputError(f"argument {key!r} must be a string")
        if kind == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ToolInputError(f"argument {key!r} must be an integer")
            if "minimum" in spec and value < spec["minimum"]:
                raise ToolInputError(f"argument {key!r} must be >= {spec['minimum']}")
            if "maximum" in spec and value > spec["maximum"]:
                raise ToolInputError(f"argument {key!r} must be <= {spec['maximum']}")
        if kind == "boolean" and not isinstance(value, bool):
            raise ToolInputError(f"argument {key!r} must be a boolean")
        if "enum" in spec and value not in spec["enum"]:
            raise ToolInputError(f"argument {key!r} must be one of {spec['enum']}")
    return arguments


def _default_eval_runner(arguments: dict[str, Any]) -> dict[str, Any]:
    from .evals import run_eval
    from .scanner.base import all_check_names

    checks = [c.strip() for c in str(arguments.get("checks", "")).split(",") if c.strip()] or None
    if checks:
        unknown = [c for c in checks if c not in all_check_names()]
        if unknown:
            raise ToolInputError(f"unknown checks: {unknown}. Available: {all_check_names()}")
    report = run_eval(active=not arguments.get("safe_only", False), checks=checks)
    s = report["scanner"]
    out = {
        "cases": s["cases"],
        "true_positives": s["true_positives"],
        "false_positives": s["false_positives"],
        "false_negatives": s["false_negatives"],
        "precision": s["precision"],
        "recall": s["recall"],
        "f1": s["f1"],
        "controls_passed": s["controls_passed"],
        "failed_controls": [c["id"] for c in s["controls"] if not c["passed"]],
        "requests_made": report.get("requests_made"),
        "elapsed_ms": report.get("elapsed_ms"),
    }
    if report.get("benchmark"):
        out["benchmark"] = report["benchmark"]
    return out


class ReadOnlyMcpServer:
    def __init__(
        self,
        *,
        scope_path: str | Path | None = None,
        findings_path: str | Path | None = None,
        log_path: str | Path | None = None,
        eval_runner: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        skills_dir: str | Path | None = None,
    ) -> None:
        self.scope_path = Path(scope_path) if scope_path else None
        self.findings_path = Path(findings_path) if findings_path else Path("findings.json")
        self.log_path = Path(log_path) if log_path else default_log_path()
        self.skills_dir = Path(skills_dir) if skills_dir else None
        self.eval_runner = eval_runner or _default_eval_runner
        self._tools = {t["name"]: t for t in TOOLS}
        assert set(self._tools) == set(READ_ONLY_TOOLS)

    # --- logging ---------------------------------------------------------

    def _log_invocation(self, entry: dict[str, Any]) -> None:
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    # --- tool handlers (all read-only) -----------------------------------

    def _resolve(self, arguments: dict[str, Any], key: str, default: Path | None) -> Path:
        raw = arguments.get(key)
        if raw:
            return Path(str(raw))
        if default is None:
            raise ToolResultError("no path configured; pass 'path' or start the server with the matching option")
        return default

    def _load_store(self, path: Path) -> FindingsStore:
        if not path.exists():
            raise ToolResultError(f"findings file not found: {path}")
        if not path.is_file():
            raise ToolResultError(f"not a file: {path}")
        try:
            return FindingsStore(path)
        except (ValueError, json.JSONDecodeError) as exc:
            raise ToolResultError(f"invalid findings file {path}: {exc}") from exc

    def tool_scope_check(self, arguments: dict[str, Any]) -> dict[str, Any]:
        url = arguments["url"]
        raw_scope = arguments.get("scope")
        scope_path = Path(raw_scope) if raw_scope else self.scope_path
        if scope_path is None:
            return {"url": url, "allowed": False, "reason": "no scope policy configured (pass scope= or start with --scope)"}
        if not scope_path.exists():
            raise ToolResultError(f"scope file not found: {scope_path}")
        try:
            policy = ScopePolicy.load(scope_path)
            guard = ScopeGuard(policy, active=False)
            guard.check(url)
        except ScopeViolation as exc:
            try:
                policy = ScopePolicy.load(scope_path)
                return {"url": url, "allowed": False, "reason": str(exc), "engagement": policy.engagement, "authorized": policy.authorized}
            except Exception:  # noqa: BLE001 - report the denial even if the scope could not be re-read
                return {"url": url, "allowed": False, "reason": str(exc)}
        except (ValueError, KeyError) as exc:
            raise ToolResultError(f"invalid scope or URL: {exc}") from exc
        return {"url": url, "allowed": True, "reason": "in scope", "engagement": policy.engagement, "authorized": policy.authorized}

    def tool_list_findings(self, arguments: dict[str, Any]) -> dict[str, Any]:
        path = self._resolve(arguments, "path", self.findings_path)
        store = self._load_store(path)
        items = store.all()
        if arguments.get("severity"):
            items = [f for f in items if f.severity == arguments["severity"]]
        if arguments.get("bug_class"):
            prefix = arguments["bug_class"]
            items = [f for f in items if f.bug_class == prefix or f.bug_class.startswith(prefix.rstrip(".") + ".") or f.bug_class.startswith(prefix)]
        limit = arguments.get("limit", 50)
        rows = [
            {
                "id": f.id,
                "title": f.title,
                "bug_class": f.bug_class,
                "severity": f.severity,
                "confidence": f.confidence,
                "method": f.method,
                "url": f.url,
                "parameter": f.parameter,
                "cwe": f.cwe,
                "triaged": bool(f.ai_review),
                "gate_passed": None if not f.ai_review or not f.ai_review.get("gate") else bool(f.ai_review["gate"].get("passed")),
            }
            for f in items[:limit]
        ]
        return {"path": str(path), "total": len(items), "returned": len(rows), "limit": limit, "findings": rows}

    def tool_summarize_report(self, arguments: dict[str, Any]) -> dict[str, Any]:
        path = self._resolve(arguments, "path", self.findings_path)
        store = self._load_store(path)
        findings = store.all()
        by_severity = {s: 0 for s in reversed(SEVERITY_ORDER)}
        by_confidence: dict[str, int] = {}
        for f in findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
            by_confidence[f.confidence] = by_confidence.get(f.confidence, 0) + 1
        clusters = cluster_findings(findings)
        triaged = [f for f in findings if f.ai_review]
        gates = [f.ai_review.get("gate") for f in triaged if f.ai_review.get("gate")]
        return {
            "path": str(path),
            "total": len(findings),
            "bySeverity": by_severity,
            "byConfidence": by_confidence,
            "rootCauses": len(clusters),
            "duplicates": len(findings) - len(clusters),
            "duplicateClusters": sum(1 for c in clusters if c.duplicate_count > 0),
            "largestCluster": max((c.size for c in clusters), default=0),
            "triage": {"triaged": len(triaged), "gatePassed": sum(1 for g in gates if g.get("passed")), "gateFailed": sum(1 for g in gates if not g.get("passed"))},
            "topFindings": [{"id": f.id, "severity": f.severity, "bug_class": f.bug_class, "url": f.url, "confidence": f.confidence} for f in findings[:5]],
        }

    def tool_triage_status(self, arguments: dict[str, Any]) -> dict[str, Any]:
        path = self._resolve(arguments, "path", self.findings_path)
        store = self._load_store(path)
        findings = store.all()
        failed_counts: dict[str, int] = {}
        rows = []
        for f in findings:
            review = f.ai_review or {}
            gate = review.get("gate") if review else None
            failed = list((gate or {}).get("reasons", {}).keys()) if gate else []
            for key in failed:
                failed_counts[key] = failed_counts.get(key, 0) + 1
            rows.append(
                {
                    "id": f.id,
                    "bug_class": f.bug_class,
                    "confidence": f.confidence,
                    "triaged": bool(review),
                    "is_true_positive": review.get("is_true_positive") if review else None,
                    "ai_confidence": review.get("confidence") if review else None,
                    "gate_passed": None if not gate else bool(gate.get("passed")),
                    "failed_checks": failed,
                    "confidence_score": None if not gate else gate.get("confidence_score"),
                }
            )
        gates = [r for r in rows if r["gate_passed"] is not None]
        return {
            "path": str(path),
            "total": len(findings),
            "triaged": sum(1 for r in rows if r["triaged"]),
            "untriaged": sum(1 for r in rows if not r["triaged"]),
            "gatePassed": sum(1 for r in gates if r["gate_passed"]),
            "gateFailed": sum(1 for r in gates if not r["gate_passed"]),
            "failedChecks": failed_counts,
            "findings": rows,
        }

    def tool_run_eval(self, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.eval_runner(arguments)

    def _skill_corpus(self):
        from .skills import DEFAULT_PLAYBOOKS_DIR, load_skills, resolve_skills_dir

        root = resolve_skills_dir(self.skills_dir) if self.skills_dir else DEFAULT_PLAYBOOKS_DIR
        return root, load_skills(root)

    def tool_list_skills(self, arguments: dict[str, Any]) -> dict[str, Any]:
        root, corpus = self._skill_corpus()
        skills = corpus.skills
        if arguments.get("domain"):
            wanted = arguments["domain"].strip().lower()
            skills = [s for s in skills if s.domain.lower() == wanted or s.domain_slug == wanted]
        if arguments.get("severity"):
            skills = [s for s in skills if s.severity == arguments["severity"]]
        limit = arguments.get("limit", 100)
        rows = [
            {
                "id": s.id,
                "name": s.name,
                "domain": s.domain,
                "severity": s.severity,
                "description": s.description,
                "tags": list(s.tags),
            }
            for s in skills[:limit]
        ]
        return {
            "root": str(root),
            "total": len(corpus.skills),
            "matched": len(skills),
            "count": len(rows),
            "errors": corpus.errors[:10],
            "skills": rows,
        }

    def tool_show_skill(self, arguments: dict[str, Any]) -> dict[str, Any]:
        _root, corpus = self._skill_corpus()
        skill = corpus.by_id().get(arguments["id"])
        if skill is None:
            raise ToolResultError(f"unknown skill id: {arguments['id']}")
        payload = skill.to_dict()
        payload["body"] = skill.body
        return payload

    def tool_route_skills(self, arguments: dict[str, Any]) -> dict[str, Any]:
        from .skills import route

        _root, corpus = self._skill_corpus()
        hits = route(
            arguments["query"],
            corpus.skills,
            top_k=arguments.get("top_k", 3),
            domain=arguments.get("domain"),
        )
        return {"query": arguments["query"], "hits": [h.to_dict() for h in hits], "count": len(hits)}

    def tool_validate_skills(self, arguments: dict[str, Any]) -> dict[str, Any]:
        from .skills import validate_directory

        report = validate_directory(self.skills_dir, strict=bool(arguments.get("strict", False)))
        return report.to_dict()

    def tool_export_preview(self, arguments: dict[str, Any]) -> dict[str, Any]:
        from .skills import export_preview, load_skills, parse_harnesses, resolve_skills_dir

        try:
            harnesses = parse_harnesses(arguments["harness"])
        except ValueError as exc:
            raise ToolResultError(str(exc)) from exc
        root = resolve_skills_dir(self.skills_dir) if self.skills_dir else None
        corpus = load_skills(root)
        ids = [i.strip() for i in arguments.get("ids", "").split(",") if i.strip()] or None
        try:
            entries = export_preview(
                corpus.skills,
                harnesses,
                arguments["out"],
                domain=arguments.get("domain") or None,
                ids=ids,
            )
        except ValueError as exc:
            raise ToolResultError(str(exc)) from exc
        return {"harness": harnesses, "out": arguments["out"], "count": len(entries), "writes": False, "entries": entries}

    def call_tool(self, name: str, arguments: Any, request_id: Any = None) -> dict[str, Any]:
        started = time.monotonic()
        entry: dict[str, Any] = {"ts": _now(), "request_id": request_id, "tool": name, "arguments": _truncate(arguments)}
        if name not in self._tools:
            entry.update({"outcome": "rejected", "is_error": True, "error": "unknown tool"})
            entry["duration_ms"] = round((time.monotonic() - started) * 1000, 2)
            self._log_invocation(entry)
            raise McpRpcError(-32602, f"unknown tool: {name}. Available: {', '.join(READ_ONLY_TOOLS)}")
        schema = self._tools[name]["inputSchema"]
        try:
            args = validate_arguments(schema, arguments)
        except ToolInputError as exc:
            entry.update({"outcome": "invalid_params", "is_error": True, "error": str(exc)})
            entry["duration_ms"] = round((time.monotonic() - started) * 1000, 2)
            self._log_invocation(entry)
            raise McpRpcError(-32602, f"invalid arguments: {exc}") from exc
        handler = getattr(self, f"tool_{name}")
        try:
            result = handler(args)
            is_error = False
            text = json.dumps(result, ensure_ascii=False)
        except ToolResultError as exc:
            result = {"error": str(exc)}
            is_error = True
            text = json.dumps(result, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001 - tool failures are returned to the client, never crash the server
            result = {"error": f"{type(exc).__name__}: {exc}"}
            is_error = True
            text = json.dumps(result, ensure_ascii=False)
        if len(text) > MAX_TOOL_OUTPUT_CHARS:
            text = text[:MAX_TOOL_OUTPUT_CHARS] + "... (truncated)"
        entry.update({"outcome": "error" if is_error else "ok", "is_error": is_error, "duration_ms": round((time.monotonic() - started) * 1000, 2)})
        self._log_invocation(entry)
        return {"content": [{"type": "text", "text": text}], "structuredContent": result, "isError": is_error}

    # --- JSON-RPC ----------------------------------------------------------

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return {"jsonrpc": "2.0", "id": message.get("id") if isinstance(message, dict) else None, "error": {"code": -32600, "message": "Invalid Request"}}
        method = message["method"]
        params = message.get("params") or {}
        is_notification = "id" not in message
        request_id = message.get("id")
        if is_notification:
            return None
        try:
            if not isinstance(params, dict):
                raise McpRpcError(-32602, "params must be an object")
            if method == "initialize":
                requested = params.get("protocolVersion")
                version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
                result: Any = {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                    "instructions": "Read-only security tools: scope_check, list_findings, summarize_report, triage_status, run_eval, list_skills, show_skill, route_skills, validate_skills, export_preview. Nothing here modifies files or targets.",
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                name = params.get("name")
                if not isinstance(name, str) or not name:
                    raise McpRpcError(-32602, "tools/call requires a tool name")
                result = self.call_tool(name, params.get("arguments"), request_id=request_id)
            elif method == "resources/list":
                result = {"resources": []}
            elif method == "prompts/list":
                result = {"prompts": []}
            else:
                raise McpRpcError(-32601, f"Method not found: {method}")
        except McpRpcError as exc:
            error: dict[str, Any] = {"code": exc.code, "message": exc.message}
            if exc.data is not None:
                error["data"] = exc.data
            return {"jsonrpc": "2.0", "id": request_id, "error": error}
        return {"jsonrpc": "2.0", "id": request_id, "result": result}


class ToolResultError(Exception):
    """A tool ran but failed (reported as a tool result with isError true)."""


def serve_stdio(
    *,
    scope_path: str | Path | None = None,
    findings_path: str | Path | None = None,
    log_path: str | Path | None = None,
    inp: TextIO | None = None,
    out: TextIO | None = None,
    eval_runner: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    skills_dir: str | Path | None = None,
) -> int:
    server = ReadOnlyMcpServer(
        scope_path=scope_path,
        findings_path=findings_path,
        log_path=log_path,
        eval_runner=eval_runner,
        skills_dir=skills_dir,
    )
    inp = inp or sys.stdin
    out = out or sys.stdout
    for line in inp:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc.msg}"}}
        else:
            if isinstance(message, list):
                responses = [r for r in (server.handle_message(m) for m in message) if r is not None]
                resp = responses  # type: ignore[assignment]
            else:
                resp = server.handle_message(message)
        if resp is not None:
            if isinstance(resp, list):
                if resp:
                    out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            else:
                out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()
    return 0
