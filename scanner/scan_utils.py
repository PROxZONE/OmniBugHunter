"""Shared helpers for building probe requests from discovered endpoints/recipes."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from .base import DiscoveredEndpoint, ScanContext


def collect_targets(ctx: ScanContext) -> list[DiscoveredEndpoint]:
    """Endpoints worth probing: crawled + recipe supplied, de-duplicated."""
    targets: list[DiscoveredEndpoint] = []
    seen: set[tuple] = set()
    for ep in list(ctx.discovery.endpoints) + _recipe_endpoints(ctx):
        key = (ep.method, ep.url, tuple(sorted(ep.params)))
        if key not in seen:
            seen.add(key)
            targets.append(ep)
    return targets


def _recipe_endpoints(ctx: ScanContext) -> list[DiscoveredEndpoint]:
    out = []
    for item in ctx.recipe.get("endpoints", []):
        params = item.get("params") or []
        url = item["url"]
        if not url.startswith("http"):
            url = ctx.client.origin(ctx.base_url) + (url if url.startswith("/") else "/" + url)
        out.append(
            DiscoveredEndpoint(
                method=item.get("method", "GET").upper(),
                url=url,
                params=list(params) if isinstance(params, list) else list((params or {}).keys()),
                form_fields=params if isinstance(params, dict) else {},
                source="recipe",
            )
        )
    return out


def query_params(url: str) -> dict[str, str]:
    parsed = urlparse(url)
    if not parsed.query:
        return {}
    out = {}
    for part in parsed.query.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k] = v
        elif part:
            out[part] = ""
    return out


def same_origin(ctx: ScanContext, url: str) -> bool:
    return ctx.client.origin(url) == ctx.client.origin(ctx.base_url)
