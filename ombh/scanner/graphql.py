"""GraphQL: finds endpoints, turns the schema into testable calls and checks server settings."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from ..http import Response
from ..models import Finding
from .base import Check, DiscoveredEndpoint, ScanContext, register
from .scan_utils import full_url, in_scope

PATHS = ("/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/api/v1/graphql", "/query", "/gql", "/api")
SCHEMA_QUERY = (
    "query{__schema{queryType{name} mutationType{name} types{kind name fields{name args{name type{kind name ofType{kind name ofType{kind name ofType{name}}}}}"
    " type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}}}}"
)


def _leaf(kind: dict[str, Any] | None) -> tuple[str, str]:
    while kind and kind.get("ofType"):
        kind = kind["ofType"]
    return (kind or {}).get("kind") or "SCALAR", (kind or {}).get("name") or "String"


def _written(kind: dict[str, Any] | None) -> str:
    if not kind:
        return "String"
    if kind.get("kind") == "NON_NULL":
        return _written(kind.get("ofType")) + "!"
    if kind.get("kind") == "LIST":
        return f"[{_written(kind.get('ofType'))}]"
    return kind.get("name") or "String"


def _example(name: str) -> Any:
    return {"Int": 1, "Float": 1.0, "Boolean": True, "ID": "1"}.get(name, "test")


def calls(schema: dict[str, Any], url: str, mutations: bool = False) -> list[DiscoveredEndpoint]:
    """One request per query field, with its arguments as variables, so every check can test them."""
    types = {t["name"]: t for t in schema.get("types") or [] if isinstance(t, dict) and t.get("name")}
    out = []
    for operation, key in (("query", "queryType"), ("mutation", "mutationType")):
        if operation == "mutation" and not mutations:
            continue
        for field in (types.get((schema.get(key) or {}).get("name") or "", {}).get("fields") or [])[:60]:
            if operation == "mutation" and re.search(r"delete|remove|destroy|drop|reset|disable", field["name"], re.I):
                continue
            arguments = [a for a in field.get("args") or [] if _leaf(a.get("type"))[0] in ("SCALAR", "ENUM")]
            if any(_written(a.get("type")).endswith("!") and a not in arguments for a in field.get("args") or []):
                continue
            kind, name = _leaf(field.get("type"))
            picked = [f["name"] for f in (types.get(name, {}).get("fields") or []) if _leaf(f.get("type"))[0] in ("SCALAR", "ENUM") and not f.get("args")][:12]
            if kind in ("OBJECT", "INTERFACE") and not picked:
                continue
            selection = "{" + " ".join(picked) + "}" if picked else ""
            head = "(" + ",".join(f"${a['name']}:{_written(a['type'])}" for a in arguments) + ")" if arguments else ""
            passed = "(" + ",".join(f"{a['name']}:${a['name']}" for a in arguments) + ")" if arguments else ""
            body = {"query": f"{operation}{head}{{{field['name']}{passed}{selection}}}", "variables": {a["name"]: _example(_leaf(a["type"])[1]) for a in arguments}}
            out.append(DiscoveredEndpoint("POST", url, params=[a["name"] for a in arguments], source="graphql", json=body))
    return out


def _ask(ctx: ScanContext, url: str, query: Any, **kw: Any) -> Response:
    return ctx.client.post_json(url, {"query": query} if isinstance(query, str) else query, **kw)


def is_graphql(resp: Response) -> bool:
    data = resp.json
    return isinstance(data, dict) and (isinstance(data.get("data"), dict) and data["data"].get("__typename") is not None or any("locations" in e or "Syntax Error" in str(e) or "GraphQL" in str(e) for e in (data.get("errors") or []) if isinstance(e, dict)))


@register
class GraphqlSettingsCheck(Check):
    name = "graphql_settings"
    bug_class = "api.graphql_settings"
    risk = "active"
    order = 5  # early: the calls it finds are tested by all later checks
    description = "GraphQL: finds hidden endpoints and calls, field suggestions, unlimited batches, and queries over GET or plain forms (CSRF)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        named = [full_url(ctx, p) for p in ctx.recipe.get("graphql") or []] + [e.url for e in ctx.discovery.endpoints if "graphql" in e.url.lower()]
        origin = ctx.client.origin(ctx.base_url)
        urls = list(dict.fromkeys([*named, *[origin + p for p in PATHS]]))
        found = [u for u, ok in ctx.map(lambda u: (u, in_scope(ctx, u) and is_graphql(_ask(ctx, u, "query{__typename}"))), urls) if ok]
        return [f for url in found for f in self._settings(ctx, url)]

    def _settings(self, ctx: ScanContext, url: str) -> list[Finding]:
        findings = []
        schema = ((_ask(ctx, url, SCHEMA_QUERY).json or {}).get("data") or {}).get("__schema")
        if schema:
            ctx.discovery.endpoints += calls(schema, url, mutations=ctx.guard.allows("state_change") and ctx.intrusive)
            ctx.extra.pop("points", None)
        else:
            resp = _ask(ctx, url, "query{__typenam}")
            if "Did you mean" in resp.body:
                findings.append(self._finding(url, "suggestions", "GraphQL suggests field names although the schema is hidden", "low", "A misspelled field gets the answer 'Did you mean ...', which lets attackers rebuild the schema word by word.", "Switch suggestions off in production.", "CWE-200", resp))
        many = "query{" + " ".join(f"a{i}:__typename" for i in range(60)) + "}"
        resp = _ask(ctx, url, many)
        batch = ctx.client.post_json(url, [{"query": "query{__typename}"}] * 12)
        ways = []
        if resp.ok and "a59" in resp.body:
            ways.append("60 aliases in one query")
        if batch.ok and isinstance(batch.json, list) and len(batch.json) == 12:
            ways.append("a list of 12 queries in one request")
        if ways:
            findings.append(self._finding(url, "batching", "GraphQL runs many calls in one request", "low", f"The server accepted {' and '.join(ways)}. Limits on the number of requests, for example for login attempts, can be avoided.", "Limit aliases, list size and query cost.", "CWE-770", resp))
        get = ctx.client.get(url, params={"query": "query{__typename}"})
        form = ctx.client.post_form(url, {"query": "query{__typename}"})
        if is_graphql(form) and form.ok:
            findings.append(self._finding(url, "csrf", "GraphQL accepts plain form posts (CSRF)", "medium", "The endpoint runs queries sent as an ordinary form, which any website can send from a visitor's browser. It matters when the login travels in cookies.", "Accept only application/json and require a custom header.", "CWE-352", form))
        elif is_graphql(get) and get.ok:
            findings.append(self._finding(url, "get", "GraphQL accepts queries in the address (GET)", "info", "Queries over GET end up in logs and caches, and can be sent by other websites.", "Accept only POST with application/json.", "CWE-598", get))
        return findings

    def _finding(self, url: str, key: str, title: str, severity: str, text: str, fix: str, cwe: str, resp: Response) -> Finding:
        return Finding(title=title, bug_class=self.bug_class, severity=severity, url=url, method="POST", parameter=key, confidence="confirmed", description=text, impact=f"Makes attacks on {urlsplit(url).path} easier.", remediation=fix, cwe=cwe, evidence=[resp.evidence()], tags=["graphql", "api"])
