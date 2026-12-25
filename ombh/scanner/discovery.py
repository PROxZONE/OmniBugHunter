"""Safe crawling: pages, forms, scripts, API descriptions, sitemap and robots.txt.

The crawler acts like a careful visitor: it stays on the target's origin, never submits forms and
skips links that look like they delete, reset or log out.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from ..http import Response
from .base import DiscoveredEndpoint, DiscoveryResult, ScanContext
from .openapi import SPEC_PATHS, endpoints_from_spec, is_spec

MAX_PAGES = 40
MAX_DEPTH = 2
_LIMITS = {"quick": (15, 1, 5), "normal": (MAX_PAGES, MAX_DEPTH, 15), "deep": (200, 6, 60)}  # pages, depth, scripts
DESTRUCTIVE = re.compile(
    r"log[-_]?out|sign[-_]?(?:out|off)|delete|remove|destroy|drop|reset|create[-_]?db|unsubscribe|cancel|"
    r"disable|deactivate|purge|uninstall|shutdown|restart|truncate|wipe|revoke", re.I,
)
_STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|avi|mov|zip|gz|tar|rar|7z|exe|dmg|iso|docx?|xlsx?|pptx?|pdf|css)$", re.I)
_JS_CALL = re.compile(r"""(?:\bfetch|\.(get|post|put|patch|delete|ajax|open|request))\s*\(\s*(?:["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*)?(["'`])((?:https?:)?/[^"'`\s<>\\]{1,200})\3([^;]{0,200})""", re.I)
_JS_PATH = re.compile(r"""["'`](/(?:api|rest|v\d|graphql|services?|ajax|auth|admin|internal|gateway|ws)\b[^"'`\s<>\\{}|]{0,160})["'`]""", re.I)
_JS_TEMPLATE = re.compile(r"\$\{[^}]*\}|:[A-Za-z_]\w*(?=/|$)")
_ABSOLUTE = re.compile(r"""\b(?:https?|wss?)://[A-Za-z0-9.-]+(?::\d+)?""")


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.resources: list[str] = []
        self.scripts: list[str] = []
        self.inline: list[str] = []
        self.forms: list[dict] = []
        self.base = ""
        self._form: dict | None = None
        self._script: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = self.base or a["href"]
        elif tag in ("a", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("iframe", "frame") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "link" and a.get("href"):
            (self.links if a.get("rel", "").lower() in ("alternate", "next", "prev", "search") else self.resources).append(a["href"])
        elif tag in ("img", "source", "embed", "audio", "video", "object") and (a.get("src") or a.get("data")):
            self.resources.append(a.get("src") or a["data"])
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._script = []
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            target = re.search(r"url\s*=\s*['\"]?([^'\"]+)", a.get("content", ""), re.I)
            if target:
                self.links.append(target.group(1))
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "inputs": [], "enctype": a.get("enctype", "").lower()}
        elif tag in ("input", "select", "textarea", "button") and self._form is not None and a.get("name"):
            self._form["inputs"].append({"name": a["name"], "type": a.get("type", "text" if tag == "input" else tag).lower(), "value": a.get("value", "")})
        elif tag == "option" and self._form and self._form["inputs"] and self._form["inputs"][-1]["type"] == "select" and not self._form["inputs"][-1]["value"]:
            self._form["inputs"][-1]["value"] = a.get("value", "")
        for name in ("hx-get", "data-url", "data-href", "data-src", "ng-href"):
            if a.get(name):
                self.links.append(a[name])

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            self._script.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None
        elif tag == "script" and self._script is not None:
            self.inline.append("".join(self._script))
            self._script = None


def _strip(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))


def _page_key(url: str) -> str:
    """Pages that differ only in parameter values or numeric ids count as one."""
    p = urlsplit(url)
    names = ",".join(sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)}))
    return f"{p.netloc}{re.sub(r'/[0-9]+(?=/|$)', '/0', p.path or '/')}?{names}"


def script_endpoints(text: str, base: str) -> list[DiscoveredEndpoint]:
    """API calls found in JavaScript. Template variables become the example value 1."""
    out: dict[tuple[str, str], DiscoveredEndpoint] = {}

    def add(method: str, raw: str, rest: str = "") -> None:
        url = urljoin(base, _JS_TEMPLATE.sub("1", raw))
        parts = urlsplit(url)
        if _STATIC.search(parts.path) or parts.path.endswith((".js", ".map", ".html")):
            return
        fields = dict(parse_qsl(parts.query, keep_blank_values=True))
        body = {k: "test" for k in re.findall(r"[{,]\s*[\"']?([A-Za-z_]\w{0,40})[\"']?\s*:", rest.split("body", 1)[-1])[:15]} if method in ("POST", "PUT", "PATCH") else {}
        ep = DiscoveredEndpoint(method, _strip(url), params=list(fields), form_fields=fields, source="script", json=body or None)
        out.setdefault((method, _page_key(url)), ep)

    for match in _JS_CALL.finditer(text):
        verb, first, _, raw, rest = match.groups()
        named = re.search(r"method\s*:\s*[\"'](\w+)", rest or "", re.I)
        method = (first or (named.group(1) if named else "") or (verb if (verb or "").lower() in ("get", "post", "put", "patch", "delete") else "") or "GET").upper()
        add(method, raw, rest or "")
    for match in _JS_PATH.finditer(text):
        if not any(key[1] == _page_key(urljoin(base, _JS_TEMPLATE.sub("1", match.group(1)))) for key in out):
            add("GET", match.group(1))
    return list(out.values())


class _Crawler:
    def __init__(self, ctx: ScanContext, max_pages: int) -> None:
        self.ctx = ctx
        self.result = DiscoveryResult()
        self.origin = ctx.client.origin(ctx.base_url)
        pages, self.max_depth, self.max_scripts = _LIMITS[ctx.depth]
        self.max_pages = pages if max_pages == MAX_PAGES else max_pages
        self.identity = ""

    def allowed(self, url: str) -> bool:
        if self.ctx.client.origin(url) != self.origin:
            return False
        try:
            self.ctx.guard.check(url)
        except RuntimeError:  # excluded path or outside the allowed folder
            return False
        return True

    def add(self, ep: DiscoveredEndpoint) -> None:
        if self.allowed(ep.url):
            ep.identity = ep.identity or self.identity
            self.result.endpoints.append(ep)

    def add_link(self, url: str, source: str) -> None:
        parts = urlsplit(url)
        fields = dict(parse_qsl(parts.query, keep_blank_values=True))
        if fields or (source == "link" and re.search(r"/\d+(?:/|$)", parts.path)):
            self.add(DiscoveredEndpoint("GET", _strip(url), params=list(fields), form_fields=fields, source=source))

    def note_external(self, text: str) -> None:
        own = urlsplit(self.origin).netloc
        for found in _ABSOLUTE.findall(text)[:200]:
            if urlsplit(found).netloc not in ("", own):
                self.result.external.add(found)

    def crawl(self, seeds: list[str], limit: int) -> None:
        queue = [(url, 0) for url in seeds]
        seen: set[str] = set()
        fetched = 0
        while queue and fetched < limit:
            url, depth = queue.pop(0)
            key = _page_key(url)
            if key in seen or not self.allowed(url):
                continue
            seen.add(key)
            resp = self.ctx.client.get(url, identity=self.identity or None, follow_redirects=True)
            fetched += 1
            if resp.status == 0:
                continue
            if self.identity:
                self.result.seen_as.setdefault(self.identity, {})[url] = resp
            self.result.responses.append(resp)
            if not resp.ok or not self.allowed(resp.url):
                continue
            is_html = "html" in resp.content_type or (not resp.content_type and resp.body.lstrip()[:1] == "<")
            if not is_html:
                self._api_links(resp, queue, depth)
                continue
            if resp.url not in self.result.pages:
                self.result.pages.append(resp.url)
            queue += [(u, depth + 1) for u in self._page(resp) if depth < self.max_depth]

    def _api_links(self, resp: Response, queue: list[tuple[str, int]], depth: int) -> None:
        """Follow addresses inside JSON answers (HATEOAS links, pagination)."""
        if "json" not in resp.content_type or depth >= self.max_depth:
            return
        for raw in re.findall(r'"((?:https?:/)?/[A-Za-z0-9_\-./]+(?:\?[^"\s]*)?)"', resp.body)[:20]:
            target = urljoin(resp.url, raw)
            if self.allowed(target) and not DESTRUCTIVE.search(target) and not _STATIC.search(urlsplit(target).path):
                self.add_link(target, "link")
                queue.append((target, depth + 1))

    def _page(self, resp: Response) -> list[str]:
        parser = _Parser()
        try:
            parser.feed(resp.body)
            parser.close()
        except (AssertionError, ValueError):  # malformed HTML never aborts discovery
            pass
        base = urljoin(resp.url, parser.base)
        follow = []
        for link in parser.links:
            if re.match(r"\s*(?:javascript|data|mailto|tel|blob|about):", link, re.I):
                continue
            target = urljoin(base, link.strip()).split("#", 1)[0]
            if not self.allowed(target):
                self.note_external(target)
                continue
            if DESTRUCTIVE.search(urlsplit(target).path + "?" + urlsplit(target).query):
                continue
            self.add_link(target, "link")
            if not _STATIC.search(urlsplit(target).path):
                follow.append(target)
        for link in parser.resources:
            target = urljoin(base, link.strip())
            self.add_link(target, "resource") if self.allowed(target) else self.note_external(target)
        for form in parser.forms:
            action = urljoin(base, form["action"] or resp.url)
            if not self.allowed(action):
                self.note_external(action)
                continue
            fields = {i["name"]: i["value"] for i in form["inputs"] if i["type"] != "file"}
            clean_action = _strip(action)
            record = {**form, "url": clean_action, "page": resp.url, "identity": self.identity}
            if not any(f["url"] == record["url"] and f["inputs"] == record["inputs"] for f in self.result.forms):
                self.result.forms.append(record)
            if DESTRUCTIVE.search(urlsplit(action).path):
                continue
            query = dict(parse_qsl(urlsplit(action).query, keep_blank_values=True)) if form["method"] != "GET" else {}
            self.add(DiscoveredEndpoint(form["method"], action if query else clean_action, params=list(fields), form_fields=fields, source="form"))
        for src in parser.scripts:
            target = urljoin(base, src.strip())
            if self.allowed(target):
                if target not in self.result.scripts:
                    self.result.scripts.append(target)
            else:
                self.note_external(target)
        for text in parser.inline:
            if text.strip():
                self.result.inline_scripts.append((resp.url, text))
                self._script(text, resp.url)
        return follow

    def _script(self, text: str, base: str) -> None:
        self.note_external(text)
        for ep in script_endpoints(text, base):
            if not DESTRUCTIVE.search(ep.url):
                self.add(ep)

    def read_scripts(self) -> None:
        for url in self.result.scripts[: self.max_scripts]:
            if url in self.result.script_bodies:
                continue
            resp = self.ctx.client.get(url)
            if resp.ok and "html" not in resp.content_type:
                self.result.script_bodies[url] = resp.body
                self._script(resp.body, urljoin(self.origin, "/"))

    def read_robots(self) -> list[str]:
        seeds = []
        robots = self.ctx.client.get(urljoin(self.origin + "/", "robots.txt")) if self.allowed(self.origin + "/robots.txt") else None
        sitemaps = [self.origin + "/sitemap.xml"]
        if robots is not None and robots.ok and "user-agent" in robots.body.lower():
            for line in robots.body.splitlines():
                field, _, value = line.partition(":")
                value = value.split("#", 1)[0].strip()
                if field.strip().lower() == "disallow" and value and value != "/":
                    self.result.robots.append(urljoin(self.origin + "/", value.split("*", 1)[0].lstrip("/")))
                elif field.strip().lower() == "sitemap" and value:
                    sitemaps.insert(0, value)
        for url in sitemaps[:2]:
            if not self.allowed(url):
                continue
            resp = self.ctx.client.get(url)
            if resp.ok and "<loc>" in resp.body:
                seeds += [u.strip() for u in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", resp.body) if not u.strip().endswith(".xml")][: self.max_pages]
                break
        return seeds

    def read_specs(self) -> None:
        identity = next(iter(self.ctx.guard.policy.identities), "")
        known = re.findall(r"[\"'(]([^\"'()\s]*(?:openapi|swagger|api-docs)[^\"'()\s]*\.(?:json|ya?ml))", " ".join(t for _, t in self.result.inline_scripts))
        for path in list(dict.fromkeys([*known, *SPEC_PATHS[: 3 if self.ctx.quick else None]])):
            url = urljoin(self.origin + "/", path)
            if url in self.result.specs or not self.allowed(url):
                continue
            resp = self.ctx.client.get(url)
            doc = resp.json if resp.ok else None
            if is_spec(doc) and json.dumps(doc) not in (json.dumps(d) for d in self.result.specs.values()):
                self.result.specs[url] = doc
                for ep in endpoints_from_spec(doc, url, identity):
                    if not DESTRUCTIVE.search(urlsplit(ep.url).path):
                        self.add(ep)


    def read_api(self) -> None:
        """Call the documented GET operations once, so passive and access checks can study the answers."""
        for ep in [e for e in self.result.endpoints if e.source == "openapi" and e.method == "GET"][: 40 if not self.ctx.quick else 10]:
            url = ep.url + ("?" + urlencode(ep.form_fields) if ep.form_fields else "")
            if self.allowed(url):
                self.result.responses.append(self.ctx.client.get(url))
                for identity in list(self.ctx.guard.policy.identities)[:2]:
                    self.result.seen_as.setdefault(identity, {})[url] = self.ctx.client.get(url, identity=identity)


def _merge(endpoints: list[DiscoveredEndpoint]) -> list[DiscoveredEndpoint]:
    """One entry per method, address and parameter names; richer sources win over guesses from scripts."""
    rank = {"openapi": 0, "form": 1, "link": 2, "resource": 3, "script": 4}
    uniq: dict[tuple, DiscoveredEndpoint] = {}
    described = {(ep.method, _page_key(ep.url)) for ep in endpoints if ep.source == "openapi"}
    for ep in sorted(endpoints, key=lambda e: rank.get(e.source, 5)):
        if ep.source == "script" and (ep.method, _page_key(ep.url)) in described:
            continue
        key = (ep.method, _page_key(ep.url), tuple(sorted(ep.params)))
        known = uniq.get(key)
        if known is None:
            uniq[key] = ep
        elif known.identity and not ep.identity:
            known.identity = ""  # also reachable without logging in
    return list(uniq.values())


def discover(ctx: ScanContext, max_pages: int = MAX_PAGES) -> DiscoveryResult:
    crawler = _Crawler(ctx, max_pages)
    seeds = [ctx.base_url, *[urljoin(ctx.base_url, s) for s in ctx.recipe.get("seeds", [])]]
    seeds += crawler.read_robots()
    crawler.crawl(seeds, crawler.max_pages)
    if ctx.recipe.get("code_seeds"):  # pages named in the source code, after the ones the site links to
        known = {_page_key(p) for p in crawler.result.pages}
        crawler.crawl([u for u in (urljoin(ctx.base_url, s) for s in ctx.recipe["code_seeds"]) if _page_key(u) not in known], crawler.max_pages)
    crawler.read_specs()
    crawler.read_api()
    # Logged-in crawls show pages a visitor cannot reach and feed the access-control checks.
    for identity in list(ctx.guard.policy.identities)[:3]:
        crawler.identity = identity
        crawler.crawl(seeds, max(5, crawler.max_pages // 2))
    crawler.identity = ""
    crawler.read_scripts()
    crawler.result.endpoints = _merge(crawler.result.endpoints)
    return crawler.result
