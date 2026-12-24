"""Insertion points: every place in a request where a test value can be placed.

Query and form fields, JSON values, path segments, cookies, headers and (in deep mode) parameter
names. Requests start from a known-good value for every other field, so the application gets as
far as the code under test.
"""

from __future__ import annotations

import copy
import json as _json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from ..http import Response
from ..models import Finding
from .base import Check, DiscoveredEndpoint, ScanContext

KINDS = ("query", "form", "json", "path", "cookie", "header", "name")
# Tokens the application checks before anything else; changing them only yields "invalid token" pages.
_SKIP_NAMES = re.compile(r"^(__VIEWSTATE\w*|__EVENT\w+|__RequestVerificationToken|_?csrf\w*|_?xsrf\w*|authenticity_token|_token|nonce|g-recaptcha-response)$", re.I)
# Forms that only look something up. Other forms may store data or send mail, so they are left alone when the
# engagement does not allow state changes (unless the recipe names them).
_LOOKUP_FORM = re.compile(r"search|find|query|filter|lookup|browse|\bq\b|keyword", re.I)
_ID_SEGMENT = re.compile(r"^(\d{1,19}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24})$")
DEEP_HEADERS = {"Referer": "https://www.example.com/", "User-Agent": "Mozilla/5.0", "X-Forwarded-For": "203.0.113.7"}
_CACHE_LIMIT = 4000
_CACHE_BODY_LIMIT = 100_000


@dataclass(eq=False)
class Point:
    ep: DiscoveredEndpoint
    kind: str
    name: str
    value: str
    path: tuple[Any, ...] = field(default_factory=tuple)  # JSON path, or the index of a path segment
    container: str = ""  # for kind "name": query, form or header

    @property
    def label(self) -> str:
        return {
            "query": f"query parameter '{self.name}'",
            "form": f"form field '{self.name}'",
            "json": f"JSON field '{self.name}'",
            "path": f"path segment '{self.name}'",
            "cookie": f"cookie '{self.name}'",
            "header": f"header '{self.name}'",
            "name": f"name of {self.container} parameter '{self.name}'",
        }[self.kind]


def example_value(name: str) -> str:
    """A plausible value for a parameter we have never seen filled in."""
    low = name.lower()
    if "mail" in low:
        return "test@example.com"
    if re.search(r"(^|_|-)(id|ids|no|num|number|page|limit|offset|count|size|qty|quantity|year|month|day|age|zip|pin)$|[a-z]Id$", name, re.I):
        return "1"
    if "date" in low:
        return "2024-01-01"
    if low in ("url", "uri", "link", "href", "callback", "redirect", "next", "return", "webhook"):
        return "https://www.example.com/"
    if "phone" in low or "mobile" in low:
        return "5550100"
    return "test"


def field_values(ep: DiscoveredEndpoint) -> dict[str, str]:
    names = list(ep.params) + [k for k in ep.form_fields if k not in ep.params]
    return {n: str(ep.form_fields.get(n) or example_value(n)) for n in names}


def _json_leaves(node: Any, path: tuple[Any, ...] = ()) -> list[tuple[tuple[Any, ...], Any]]:
    if isinstance(node, dict):
        return [leaf for k, v in node.items() for leaf in _json_leaves(v, path + (k,))]
    if isinstance(node, list):
        return [leaf for i, v in enumerate(node[:3]) for leaf in _json_leaves(v, path + (i,))]
    return [(path, node)]


def _json_set(node: Any, path: tuple[Any, ...], value: Any) -> Any:
    out = copy.deepcopy(node)
    cur = out
    for key in path[:-1]:
        cur = cur[key]
    if path:
        cur[path[-1]] = value
        return out
    return value


def points_for(ep: DiscoveredEndpoint, deep: bool = False) -> list[Point]:
    points: list[Point] = []
    split = urlsplit(ep.url)
    for name, value in parse_qsl(split.query, keep_blank_values=True):
        points.append(Point(ep, "query", name, value))
    in_query = ep.method in ("GET", "HEAD", "DELETE", "OPTIONS")
    seen = {p.name for p in points}
    if ep.json is None:
        for name, value in field_values(ep).items():
            if name not in seen:
                points.append(Point(ep, "query" if in_query else "form", name, value))
    else:
        for path, value in _json_leaves(ep.json):
            text = "true" if value is True else "false" if value is False else "" if value is None else str(value)
            points.append(Point(ep, "json", ".".join(str(p) for p in path) or "body", text, path))
        for name in ep.params:  # query parameters documented next to a JSON body
            if name not in seen and in_query:
                points.append(Point(ep, "query", name, str(ep.form_fields.get(name) or example_value(name))))
    segments = split.path.split("/")
    if ep.path_params:
        for name, value in ep.path_params.items():
            encoded = quote(value, safe="")
            for i, segment in enumerate(segments):
                if segment in (value, encoded):
                    points.append(Point(ep, "path", name, value, (i,)))
                    break
    else:
        for i, segment in enumerate(segments):
            if _ID_SEGMENT.match(segment):
                points.append(Point(ep, "path", segment, segment, (i,)))
    points += [Point(ep, "cookie", n, unquote(v)) for n, v in ep.cookies.items()]
    points += [Point(ep, "header", n, v) for n, v in ep.headers.items()]
    if deep:
        have = {h.lower() for h in ep.headers}
        points += [Point(ep, "header", n, v) for n, v in DEEP_HEADERS.items() if n.lower() not in have]
        points += [Point(ep, "name", p.name, p.name, container=p.kind) for p in points if p.kind in ("query", "form", "header") and p.name not in DEEP_HEADERS]
    return [p for p in points if not _SKIP_NAMES.match(p.name)]


def may_probe(ctx: ScanContext, ep: DiscoveredEndpoint) -> bool:
    """Whether test values may be sent to this endpoint under the engagement rules."""
    if ep.source == "recipe" or ep.method in ("GET", "HEAD", "OPTIONS"):
        return True
    if ep.method == "DELETE":
        return ctx.intrusive
    if ctx.guard.allows("state_change"):
        return True
    return ep.method == "POST" and bool(_LOOKUP_FORM.search(" ".join([urlsplit(ep.url).path, *ep.params])))


def all_points(ctx: ScanContext, kinds: tuple[str, ...] | None = None, methods: tuple[str, ...] | None = None) -> list[Point]:
    """Insertion points of every discovered endpoint. The list is built once per scan."""
    from .scan_utils import collect_targets

    cached = ctx.extra.get("points")
    targets = collect_targets(ctx)
    if cached is None or cached[0] != len(targets):
        points = [p for ep in targets if may_probe(ctx, ep) for p in points_for(ep, ctx.deep)]
        cached = (len(targets), points)
        ctx.extra["points"] = cached
    return [p for p in cached[1] if (kinds is None or p.kind in kinds) and (methods is None or p.ep.method in methods)]


def _cookie_value(value: str) -> str:
    return quote(value, safe="!#$&'()*-./:<=>?@[]^_`{|}~")


def build_request(point: Point, value: str) -> dict[str, Any]:
    """Arguments for ``HttpClient.request`` with ``value`` placed at ``point``."""
    ep = point.ep
    split = urlsplit(ep.url)
    query = parse_qsl(split.query, keep_blank_values=True)
    fields = field_values(ep)
    in_query = ep.method in ("GET", "HEAD", "DELETE", "OPTIONS")
    if in_query and ep.json is None:
        query += [(n, v) for n, v in fields.items() if n not in {k for k, _ in query}]
    form = None if in_query or ep.json is not None else list(fields.items())
    body = ep.json
    headers, cookies = dict(ep.headers), dict(ep.cookies)
    path = split.path

    if point.kind == "query":
        if any(k == point.name for k, _ in query):
            query = [(k, value if k == point.name else v) for k, v in query]
        else:
            query.append((point.name, value))
    elif point.kind == "form":
        form = [(k, value if k == point.name else v) for k, v in (form or [])]
    elif point.kind == "json":
        body = _json_set(ep.json, point.path, value)
    elif point.kind == "path":
        segments = path.split("/")
        segments[point.path[0]] = quote(value, safe="")
        path = "/".join(segments)
    elif point.kind == "cookie":
        cookies[point.name] = _cookie_value(value)  # other cookies are replayed exactly as the server set them
    elif point.kind == "header":
        headers[point.name] = value
    elif point.kind == "name":
        if point.container == "query":
            query = [(value if k == point.name else k, v) for k, v in query]
        elif point.container == "form":
            form = [(value if k == point.name else k, v) for k, v in (form or [])]
        else:
            headers = {(value if k == point.name else k): v for k, v in headers.items()}
    args: dict[str, Any] = {"url": urlunsplit((split.scheme, split.netloc, path, urlencode(query, quote_via=quote), ""))}
    if body is not None and not in_query:
        args["json_body"] = body
    elif form is not None:
        args["form"] = form
    if headers:
        args["headers"] = headers
    if cookies:
        args["cookies"] = cookies
    if ep.identity:
        args["identity"] = ep.identity
    return args


def send(ctx: ScanContext, point: Point, value: str, *, fresh: bool = False, timeout: float | None = None) -> Response:
    """Send ``value`` at ``point``. Repeats of the same probe are answered from memory unless ``fresh``."""
    cache: dict[tuple[int, str], Response] = ctx.extra.setdefault("probe_cache", {})
    key = (id(point), value if isinstance(value, str) else repr(value))
    if not fresh and key in cache:
        return cache[key]
    args = build_request(point, value)
    resp = ctx.client.request(point.ep.method, args.pop("url"), timeout=timeout, **args)
    if resp.status and len(resp.body) <= _CACHE_BODY_LIMIT and len(cache) < _CACHE_LIMIT:
        cache[key] = resp
    return resp


def baseline(ctx: ScanContext, point: Point, *, fresh: bool = False) -> Response:
    """The untouched request. All points of one endpoint share it."""
    cache: dict[int, Response] = ctx.extra.setdefault("baselines", {})
    key = id(point.ep)
    if not fresh and key in cache:
        return cache[key]
    resp = send(ctx, point, point.value, fresh=True)
    cache.setdefault(key, resp)
    return resp


def describe(value: str, limit: int = 160) -> str:
    shown = _json.dumps(value, ensure_ascii=False)
    return shown if len(shown) <= limit else shown[: limit - 3] + '..."'


def renamed(ctx: ScanContext, point: Point, name: str, value: str) -> Response:
    """Send ``value`` under a changed parameter name, e.g. ``user[$ne]``."""
    marker = Point(point.ep, point.kind, point.name, point.value, point.path, point.container)
    args = build_request(marker, value)
    split = urlsplit(args["url"])
    if point.kind == "query":
        pairs = [(name if k == point.name else k, v) for k, v in parse_qsl(split.query, keep_blank_values=True)]
        args["url"] = urlunsplit((split.scheme, split.netloc, split.path, urlencode(pairs, quote_via=quote), ""))
    elif point.kind == "form":
        args["form"] = [(name if k == point.name else k, v) for k, v in args.get("form") or []]
    return ctx.client.request(point.ep.method, args.pop("url"), **args)


def point_finding(point: Point, *, title: str, **fields: Any) -> Finding:
    """A finding located at an insertion point."""
    fields.setdefault("url", point.ep.url)
    fields.setdefault("method", point.ep.method)
    fields.setdefault("parameter", point.name)
    tags = list(fields.pop("tags", []))
    if point.kind not in ("query", "form"):
        tags.append(f"via-{point.kind}")
    return Finding(title=f"{title} in {point.label}", tags=tags, **fields)


class PointCheck(Check):
    """A check that tests insertion points one by one, in parallel, and reports at most one finding for each."""

    kinds: tuple[str, ...] | None = None
    methods: tuple[str, ...] | None = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")

    def wants(self, ctx: ScanContext, point: Point) -> bool:
        return True

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        return None

    def run(self, ctx: ScanContext) -> list[Finding]:
        points = [p for p in all_points(ctx, self.kinds, self.methods) if self.wants(ctx, p)]
        return [f for f in ctx.map(lambda p: self.probe(ctx, p), points) if f]
