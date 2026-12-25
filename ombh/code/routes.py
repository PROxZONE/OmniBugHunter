"""Web addresses that a program answers, read from its source code.

The live scan uses them to test back-end pages that no link points to.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Route:
    method: str
    path: str
    query: list[str] = field(default_factory=list)
    body: list[str] = field(default_factory=list)
    json: bool = False
    source: str = ""

    def to_endpoint(self) -> dict:
        """The form used in recipe files."""
        out: dict = {"method": self.method, "url": self.path}
        if self.method == "GET" or self.query:
            out["params"] = {name: _example(name) for name in self.query}
        if self.method != "GET" and self.body:
            if self.json:
                out["json"] = {name: _example(name) for name in self.body}
            else:
                out["params"] = {**out.get("params", {}), **{name: _example(name) for name in self.body}}
        return out


_ROUTES = {
    "python": (r"@\w+(?:\.\w+)*\.(route|get|post|put|patch|delete)\s*\(\s*[rf]?[\"']([^\"']*)[\"']([^)]*)\)", r"(?<!\w)(?:re_)?(path|url)\s*\(\s*r?[\"']([^\"']*)[\"']\s*,\s*([^)\n]*)"),
    "javascript": (r"\b(?:app|router|server|api|fastify|\w+Router)\.(get|post|put|patch|delete|all)\s*\(\s*[\"'`](/[^\"'`]*)[\"'`]()", r"@(Get|Post|Put|Patch|Delete)\s*\(\s*(?:[\"'`]([^\"'`]*)[\"'`])?\s*\)()"),
    "php": (r"\bRoute::(get|post|put|patch|delete|any)\s*\(\s*[\"']([^\"']*)[\"']()", r"\$(?:app|router|r)->(get|post|put|patch|delete|any)\s*\(\s*[\"'](/[^\"']*)[\"']()"),
    "java": (r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"([^\"]*)\"([^)]*)\)",),
    "go": (r"\.(HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\s*\(\s*\"(?:(?:GET|POST|PUT|PATCH|DELETE) )?(/[^\"]*)\"()",),
    "ruby": (r"^\s*(get|post|put|patch|delete)\s*\(?\s*[\"'](/?[^\"']*)[\"']()",),
    "csharp": (r"\[Http(Get|Post|Put|Patch|Delete)\s*\(\s*\"([^\"]*)\"()", r"\.Map(Get|Post|Put|Patch|Delete)\s*\(\s*\"([^\"]*)\"()"),
}
_QUERY = r"\brequest\.args(?:\.get\s*\(|\[)\s*[\"'](\w+)|\brequest\.(?:GET|query_params)(?:\.get\s*\(|\[)\s*[\"'](\w+)|\breq(?:uest)?\.query\.(\w+)|\breq(?:uest)?\.query\[[\"'](\w+)|\$_GET\s*\[\s*[\"'](\w+)|\$request->query\s*\(\s*[\"'](\w+)|@RequestParam(?:\([^)]*\))?\s+\w+\s+(\w+)|\bURL\.Query\(\)\.Get\s*\(\s*\"(\w+)|\bc\.(?:Query|DefaultQuery|QueryParam)\s*\(\s*\"(\w+)|\bRequest\.Query\s*\[\s*\"(\w+)|\bgetParameter\s*\(\s*\"(\w+)|\[FromQuery\]\s*\w+\s+(\w+)|\bparams\[:(\w+)\]"
_FORM = r"\brequest\.(?:form|POST|values)(?:\.get\s*\(|\[)\s*[\"'](\w+)|\$_POST\s*\[\s*[\"'](\w+)|\$request->(?:input|post)\s*\(\s*[\"'](\w+)|\b(?:PostFormValue|FormValue|PostForm)\s*\(\s*\"(\w+)|\bRequest\.Form\s*\[\s*\"(\w+)"
_JSON = r"\breq(?:uest)?\.body\.(\w+)|\brequest\.json(?:\.get\s*\(|\[)\s*[\"'](\w+)|\b(?:data|body|payload)(?:\.get\s*\(|\[)\s*[\"'](\w+)"
_NEXT = 40  # lines of a handler that are read for parameter names


def _example(name: str) -> str:
    low = name.lower()
    if re.search(r"id$|^id|num|page|limit|size|count|qty|quantity|amount|price|year|age", low):
        return "1"
    if "mail" in low:
        return "test@example.org"
    if re.search(r"url|uri|link|next|return|redirect", low):
        return "/"
    return "test"


def _names(pattern: str, text: str) -> list[str]:
    return list(dict.fromkeys(next(g for g in m.groups() if g) for m in re.finditer(pattern, text)))[:25]


def _clean(path: str) -> str:
    path = re.sub(r"\(\?P<\w+>[^)]*\)|<(?:\w+:)?\w+>|\{\w+(?::[^}]*)?\??\}|:\w+\??(?:\([^)]*\))?", "1", path)
    path = path.replace("^", "").replace("$", "").replace("\\", "")
    return "/" + path.lstrip("/")


def find_routes(text: str, language: str, path: str = "") -> list[Route]:
    """``text`` must already be without comments."""
    found: list[tuple[int, int, str, str, str]] = []
    for pattern in _ROUTES.get(language, ()):
        for m in re.finditer(pattern, text, re.M):
            found.append((m.start(), m.end(), m.group(1).lower(), m.group(2) or "", m.group(3) or ""))
    found.sort()
    prefix = ""
    if language == "java":
        head = re.search(r"@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?\"([^\"]*)\"[^)]*\)\s*(?:@\w+(?:\([^)]*\))?\s*)*public\s+class", text)
        prefix = head.group(1) if head else ""
    elif language == "javascript":
        head = re.search(r"@Controller\s*\(\s*[\"'`]([^\"'`]*)", text)
        prefix = "/" + head.group(1) if head else ""
    out = []
    for i, (start, end, verb, address, rest) in enumerate(found):
        if re.search(r"[\s*]|https?:", address) or (language == "java" and prefix and address == prefix and verb == "request"):
            continue
        limit = found[i + 1][0] if i + 1 < len(found) else len(text)
        handler = "\n".join(text[end:limit].split("\n")[:_NEXT])
        methods = [verb.upper()] if verb in ("get", "post", "put", "patch", "delete") else re.findall(r"\b(GET|POST|PUT|PATCH|DELETE)\b", rest) or ["GET"]
        query, form, json_names = _names(_QUERY, handler), _names(_FORM, handler), _names(_JSON, handler)
        for method in dict.fromkeys(methods):
            body = form or json_names
            out.append(Route(method, _clean(prefix.rstrip("/") + "/" + address.lstrip("/")), query, body if method != "GET" else [], not form and bool(json_names), path))
    if language == "php" and not found and re.search(r"\$_(?:GET|POST)\b", text) and not re.search(r"(?:^|/)(?:inc|includes?|lib|src|vendor|config)/", path):
        # A classic PHP page is its own address.
        query, form = _names(_QUERY, text), _names(_FORM, text)
        address = "/" + re.sub(r"^(?:public|public_html|htdocs|www|web)/", "", path)
        out += ([Route("GET", address, query, source=path)] if query else []) + ([Route("POST", address, [], form, source=path)] if form else [])
    return out
