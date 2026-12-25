"""Shared helpers for building probe requests from discovered endpoints/recipes."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, urlparse

from ..scope import ScopeViolation
from .base import DiscoveredEndpoint, ScanContext


def collect_targets(ctx: ScanContext) -> list[DiscoveredEndpoint]:
    """Endpoints worth probing: recipe supplied + crawled, de-duplicated. The list is stable during a scan."""
    recipe = ctx.extra.get("recipe_endpoints")
    if recipe is None:
        recipe = ctx.extra["recipe_endpoints"] = _recipe_endpoints(ctx)
    targets: list[DiscoveredEndpoint] = []
    seen: set[tuple] = set()
    for ep in list(ctx.discovery.endpoints) + recipe:
        key = (ep.method, ep.url, tuple(sorted(ep.params)), ep.json is not None, tuple(sorted(ep.headers)), tuple(sorted(ep.cookies)))
        if key not in seen:
            seen.add(key)
            targets.append(ep)
    return targets


def full_url(ctx: ScanContext, url: str) -> str:
    """Absolute URL for a recipe entry that may be written as a path."""
    if url.startswith("http"):
        return url
    return ctx.client.origin(ctx.base_url) + (url if url.startswith("/") else "/" + url)


def _recipe_endpoints(ctx: ScanContext) -> list[DiscoveredEndpoint]:
    out = []
    # Addresses read from source code are treated like found ones: test values only where the engagement allows it.
    for item in [*ctx.recipe.get("endpoints", []), *({**e, "source": "code"} for e in ctx.recipe.get("code_endpoints", []))]:
        params: Any = item.get("params") or []
        body = item.get("json")
        out.append(
            DiscoveredEndpoint(
                method=item.get("method", "GET").upper(),
                url=full_url(ctx, item["url"]),
                params=[str(p) for p in params],
                form_fields={str(k): str(v) for k, v in params.items()} if isinstance(params, dict) else {},
                source=item.get("source", "") if item.get("source") == "code" else "recipe",
                headers=dict(item.get("headers") or {}),
                cookies=dict(item.get("cookies") or {}),
                json=body,
                path_params={str(k): str(v) for k, v in (item.get("path_params") or {}).items()},
                identity=item.get("identity", ""),
            )
        )
    return out


def query_params(url: str) -> dict[str, str]:
    return dict(parse_qsl(urlparse(url).query, keep_blank_values=True))


def same_origin(ctx: ScanContext, url: str) -> bool:
    return ctx.client.origin(url) == ctx.client.origin(ctx.base_url)


def in_scope(ctx: ScanContext, url: str) -> bool:
    try:
        ctx.guard.check(url)
    except ScopeViolation:
        return False
    return True
