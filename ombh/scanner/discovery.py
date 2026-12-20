"""Safe crawling: collect links, forms, query parameters and API hints."""

from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import parse_qs, urljoin, urlparse, urlunparse

from .base import DiscoveredEndpoint, DiscoveryResult, ScanContext

MAX_PAGES = 40
MAX_DEPTH = 2


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "GET").upper(),
                "inputs": [],
            }
        elif tag in ("input", "select", "textarea") and self._form is not None:
            name = a.get("name")
            if name:
                self._form["inputs"].append(
                    {
                        "name": name,
                        "type": a.get("type", "text"),
                        "value": a.get("value", ""),
                    }
                )

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _normalize(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path or "/", "", "", ""))


def discover(ctx: ScanContext, max_pages: int = MAX_PAGES) -> DiscoveryResult:
    result = DiscoveryResult()
    base_origin = ctx.client.origin(ctx.base_url)
    queue: list[tuple[str, int]] = [(ctx.base_url, 0)]
    seen: set[str] = set()

    robots_resp = ctx.client.get(urljoin(base_origin + "/", "robots.txt"))
    if robots_resp.ok and "user-agent" in robots_resp.body.lower():
        for line in robots_resp.body.splitlines():
            if line.lower().startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    result.robots.append(urljoin(base_origin + "/", path.lstrip("/")))

    while queue and len(result.pages) < max_pages:
        url, depth = queue.pop(0)
        norm = _normalize(url)
        if norm in seen:
            continue
        seen.add(norm)
        resp = ctx.client.get(url)
        if resp.status == 0 or not resp.ok:
            continue
        ctype = resp.header("content-type")
        if "html" not in ctype and resp.body.lstrip()[:1] not in ("<",):
            continue
        result.pages.append(resp.url)
        parser = _Parser()
        try:
            parser.feed(resp.body)
        except Exception:  # malformed HTML never aborts discovery
            pass

        for link in parser.links:
            target = urljoin(resp.url, link)
            if ctx.client.origin(target) != base_origin:
                continue
            p = urlparse(target)
            if _normalize(target) not in seen and depth < MAX_DEPTH:
                queue.append((target, depth + 1))
            qs = parse_qs(p.query)
            if qs:
                result.endpoints.append(
                    DiscoveredEndpoint(
                        method="GET",
                        url=urlunparse((p.scheme, p.netloc, p.path, "", "", "")),
                        params=list(qs.keys()),
                        source="link",
                    )
                )

        for form in parser.forms:
            action = urljoin(resp.url, form["action"] or resp.url)
            if ctx.client.origin(action) != base_origin:
                continue
            fields = {i["name"]: i["value"] or "test" for i in form["inputs"]}
            result.forms.append({"url": urlparse(action)._replace(query="").geturl(), **form})
            result.endpoints.append(
                DiscoveredEndpoint(
                    method=form["method"],
                    url=urlparse(action)._replace(query="").geturl(),
                    params=list(fields.keys()),
                    form_fields=fields,
                    source="form",
                )
            )
            if form["method"] == "GET":
                result.endpoints.append(
                    DiscoveredEndpoint(
                        method="GET",
                        url=urlparse(action)._replace(query="").geturl(),
                        params=list(fields.keys()),
                        form_fields=fields,
                        source="form",
                    )
                )

        for src in parser.scripts:
            target = urljoin(resp.url, src)
            if ctx.client.origin(target) == base_origin and target not in result.scripts:
                result.scripts.append(target)

    # de-duplicate endpoints by method+url+params
    uniq: dict[tuple[str, str, tuple[str, ...]], DiscoveredEndpoint] = {}
    for ep in result.endpoints:
        key = (ep.method, ep.url, tuple(sorted(ep.params)))
        uniq.setdefault(key, ep)
    result.endpoints = list(uniq.values())
    return result
