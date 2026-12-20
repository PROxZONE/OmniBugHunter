"""API checks: GraphQL introspection, OpenAPI-driven discovery hints, HTTP method exposure."""

from __future__ import annotations

import json

from ..models import Finding
from .base import Check, ScanContext, register


def _full_url(ctx: ScanContext, url: str) -> str:
    if url.startswith("http"):
        return url
    return ctx.client.origin(ctx.base_url) + (url if url.startswith("/") else "/" + url)


@register
class GraphqlCheck(Check):
    name = "graphql"
    bug_class = "api.graphql"
    risk = "safe"
    description = "GraphQL endpoint with introspection enabled"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        candidates = list(ctx.recipe.get("graphql", []) or [])
        for ep in ctx.discovery.endpoints:
            if "graphql" in ep.url.lower() and ep.url not in candidates:
                candidates.append(ep.url)
        seen: set[str] = set()
        for path in candidates:
            url = _full_url(ctx, path)
            if url in seen:
                continue
            seen.add(url)
            query = {"query": "{__schema{queryType{name} types{name}}}"}
            resp = ctx.client.post_json(url, query, headers={"Content-Type": "application/json"})
            if resp.status != 200 or not isinstance(resp.json, dict):
                continue
            data = resp.json.get("data") or {}
            schema = data.get("__schema") if isinstance(data, dict) else None
            if not schema:
                continue
            types = [t.get("name") for t in (schema.get("types") or []) if isinstance(t, dict)]
            findings.append(
                Finding(
                    title="GraphQL introspection is enabled in production",
                    bug_class="api.graphql_introspection",
                    severity="low",
                    url=url,
                    method="POST",
                    parameter="query",
                    confidence="confirmed",
                    description=(
                        f"The endpoint answered an introspection query and returned {len(types)} schema types. "
                        "This exposes the full API schema to attackers (often enables field-level IDOR hunting)."
                    ),
                    impact="Information disclosure of queries, mutations and types; aids discovery of hidden fields.",
                    remediation="Disable introspection in production or restrict it to authenticated staff.",
                    cwe="CWE-200",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    evidence=[resp.evidence("introspection query")],
                    tags=["graphql", "api"],
                )
            )
        return findings


@register
class OpenApiCheck(Check):
    name = "openapi"
    bug_class = "api.openapi"
    risk = "safe"
    description = "OpenAPI/Swagger spec discovers API endpoints with price/quantity/id parameters"

    def run(self, ctx: ScanContext) -> list[Finding]:
        origin = ctx.client.origin(ctx.base_url)
        findings: list[Finding] = []
        for path in ("/openapi.json", "/swagger.json", "/api/swagger.json", "/api/openapi.json", "/v3/api-docs"):
            url = origin + path
            try:
                resp = ctx.client.get(url)
            except Exception:
                continue
            if resp.status != 200:
                continue
            try:
                spec = json.loads(resp.body)
            except ValueError:
                continue
            if not isinstance(spec, dict) or not (spec.get("paths") or spec.get("swagger") or spec.get("openapi")):
                continue
            paths = spec.get("paths") or {}
            interesting = []
            for p, methods in paths.items():
                if not isinstance(methods, dict):
                    continue
                for method, op in methods.items():
                    if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                        continue
                    text = json.dumps(op).lower()
                    if any(k in text for k in ("price", "quantity", "amount", "coupon", "discount", "balance", "role")):
                        interesting.append(f"{method.upper()} {p}")
            if interesting:
                findings.append(
                    Finding(
                        title="Public API spec exposes business-logic endpoints",
                        bug_class="api.openapi_business_endpoints",
                        severity="low",
                        url=url,
                        method="GET",
                        parameter="",
                        confidence="confirmed",
                        description=(
                            f"{len(paths)} paths documented publicly. Business-logic candidates: "
                            + "; ".join(interesting[:15])
                        ),
                        impact="Gives attackers a map of price/quantity/role parameters to target for tampering.",
                        remediation="Restrict API documentation in production and keep schema reviews in your SDLC.",
                        cwe="CWE-200",
                        evidence=[resp.evidence("OpenAPI document")],
                        tags=["api", "openapi"],
                    )
                )
                ctx.extra.setdefault("openapi_candidates", []).extend(interesting)
                break
        return findings
