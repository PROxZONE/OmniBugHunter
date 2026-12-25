"""OmniLab Agency: a second practice app, made like a small public-service portal.

``make_agency(safe=False)`` has one planted flaw per topic. ``make_agency(safe=True)`` is the same
site with every flaw fixed, so a scanner that still reports something there is wrong. It listens on
127.0.0.1 only, keeps everything in memory and never runs input as code.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import posixpath
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

ACCOUNTS = {"token-alice": "alice", "token-bob": "bob"}
# A made-up RSA key: the app only compares tokens with it, no private key exists.
_MODULUS = int.from_bytes(b"".join(hashlib.sha256(f"omnilab-{i}".encode()).digest() for i in range(8)), "big") | (1 << 2047) | 1
_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=()",
}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _token(header: dict, payload: dict, signature: bytes) -> str:
    return ".".join((_b64(json.dumps(header).encode()), _b64(json.dumps(payload).encode()), _b64(signature)))


STAFF_TOKEN = _token({"alg": "RS256", "typ": "JWT", "kid": "main"}, {"sub": "alice", "role": "clerk"}, hashlib.sha512(b"omnilab").digest() * 4)
JWKS = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "main", "n": _b64(_MODULUS.to_bytes(256, "big")), "e": "AQAB"}]}

OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "City portal", "version": "2"},
    "components": {"securitySchemes": {"session": {"type": "apiKey", "in": "header", "name": "X-Session"}}},
    "paths": {
        "/api/citizens": {"get": {"security": [{"session": []}], "responses": {"200": {"description": "own record"}}}},
        "/api/citizens/{username}": {"get": {"security": [{"session": []}], "parameters": [{"name": "username", "in": "path", "required": True, "schema": {"type": "string"}}], "responses": {"200": {"description": "one record"}}}},
        "/api/citizens/{username}/email": {
            "put": {
                "security": [{"session": []}],
                "parameters": [{"name": "username", "in": "path", "required": True, "schema": {"type": "string"}}],
                "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"email": {"type": "string", "example": "new@example.org"}}}}}},
                "responses": {"200": {"description": "saved"}},
            }
        },
        "/api/register": {
            "post": {
                "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"username": {"type": "string", "example": "carol"}, "phone": {"type": "string", "example": "5550100"}}}}}},
                "responses": {"201": {"description": "created"}},
            }
        },
        "/api/reports": {"get": {"security": [{"session": []}], "responses": {"200": {"description": "internal reports"}}}},
    },
}
_SCHEMA = {
    "__schema": {
        "queryType": {"name": "Query"},
        "mutationType": None,
        "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [{"name": "office", "args": [{"name": "city", "type": {"kind": "SCALAR", "name": "String"}}], "type": {"kind": "SCALAR", "name": "String"}}]},
            {"kind": "SCALAR", "name": "String", "fields": None},
        ],
    }
}


class AgencyState:
    def __init__(self, safe: bool) -> None:
        self.safe = safe
        self.lock = threading.Lock()
        self.form_key = secrets.token_hex(16)
        self.comments: list[str] = ["Very helpful office."]
        self.files: dict[str, tuple[bytes, str]] = {}
        self.cache: dict[str, tuple[int, str, str]] = {}
        self.records = {n: {"username": n, "email": f"{n}@example.org", "address": f"{i} Lake Road, flat of {n}", "tax_number": f"TX-{7000 + i}-{n}"} for i, n in enumerate(("alice", "bob"), 1)}


class AgencyHandler(BaseHTTPRequestHandler):
    server_version = "portal"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    state: AgencyState

    def log_message(self, *args) -> None:
        pass

    # --- helpers ---

    def _send(self, status: int, body: bytes | str = "", kind: str = "text/html; charset=utf-8", extra: dict[str, str] | None = None) -> None:
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        for name, value in {**_HEADERS, "Content-Type": kind, "Content-Length": str(len(data)), **(extra or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, status: int, data: object) -> None:
        self._send(status, json.dumps(data), "application/json")

    def _page(self, title: str, inner: str, status: int = 200, extra: dict[str, str] | None = None) -> None:
        self._send(status, f"<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{inner}</body></html>", extra=extra)

    def _missing(self) -> None:
        self._page("Page not found", "<p>There is nothing here.</p>", 404)

    def _user(self) -> str | None:
        return ACCOUNTS.get(self.headers.get("X-Session", ""))

    def _read(self) -> bytes:
        return self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1_000_000))

    # --- requests ---

    def do_GET(self) -> None:  # noqa: N802
        split = urlsplit(self.path)
        path, query = unquote(split.path), {k: v[0] for k, v in parse_qs(split.query, keep_blank_values=True).items()}
        if not self.state.safe and self.headers.get("X-Original-URL"):
            path, forwarded = self.headers["X-Original-URL"], True
        else:
            forwarded = False
        pages = {
            "/": self._home, "/comments": self._comments, "/welcome": self._welcome, "/residents": self._residents, "/news": lambda: self._news(split.query),
            "/api/jsonp": lambda: self._jsonp(query), "/openapi.json": lambda: self._json(200, OPENAPI), "/api/reports": self._reports, "/api/citizens": self._own_record,
            "/internal/": lambda: self._internal(forwarded), "/internal": lambda: self._internal(forwarded), "/download": lambda: self._download(query), "/.well-known/jwks.json": lambda: self._json(200, JWKS),
            "/api/staff/me": self._staff, "/graphql": lambda: self._graphql_get(query), "/ws": self._websocket, "/forgot": lambda: self._page("Forgot password", "<p>Ask the desk.</p>"),
        }
        if path in pages:
            return pages[path]()
        if path.startswith("/static/"):
            return self._static(path)
        if path.startswith("/files/"):
            return self._file(path)
        if path == "/my/profile" or path.startswith("/my/profile/"):
            return self._profile(path)
        match = re.fullmatch(r"/api/citizens/([^/]+)", path)
        if match:
            return self._citizen(match.group(1))
        if not self.state.safe and path == "/manager/html":
            return self._send(401, "<h1>401 Unauthorized</h1><p>You are not authorized to view this page. See conf/tomcat-users.xml.</p>", extra={"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'})
        if not self.state.safe and path in ("/.git/HEAD", "/.git/config"):
            return self._send(200, "ref: refs/heads/main\n" if path.endswith("HEAD") else '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://git.example.org/portal.git\n', "text/plain")
        return self._missing()

    do_HEAD = do_GET  # noqa: N815

    def do_POST(self) -> None:  # noqa: N802
        path, body = urlsplit(self.path).path, self._read()
        method = self.headers.get("X-HTTP-Method-Override", "POST")
        if not self.state.safe and method not in ("GET", "HEAD", "POST", "PUT"):
            return self._send(501, "Unsupported method")
        kind = self.headers.get("Content-Type", "")
        routes = {"/comments": self._comment, "/upload": self._upload, "/forgot": self._forgot, "/assistant": self._assistant, "/graphql": self._graphql_post, "/api/register": self._register}
        if path in routes:
            return routes[path](body, kind)
        self._send(405, "", extra={"Allow": "GET, HEAD"})

    def do_PUT(self) -> None:  # noqa: N802
        body = self._read()
        match, user = re.fullmatch(r"/api/citizens/([^/]+)/email", urlsplit(self.path).path), self._user()
        if not match:
            return self._send(405, "", extra={"Allow": "GET, HEAD, POST"})
        name = unquote(match.group(1))
        if not user:
            return self._json(401, {"error": "login required"})
        if name not in self.state.records:
            return self._json(404, {"error": "unknown account"})
        if self.state.safe and name != user:
            return self._json(403, {"error": "not your account"})
        try:
            self.state.records[name]["email"] = str(json.loads(body or b"{}").get("email", ""))[:200]
        except (ValueError, AttributeError):
            return self._json(400, {"error": "bad request"})
        self._json(200, {"saved": True})

    # --- pages ---

    def _home(self) -> None:
        library = "jquery-3.7.1.min.js" if self.state.safe else "jquery-1.8.0.min.js"
        links = "".join(f'<li><a href="{p}">{p}</a></li>' for p in ("/comments", "/welcome", "/residents", "/news", "/internal/", "/my/profile", "/download?file=form.txt", "/api/jsonp?callback=show"))
        self._page("City portal", f'<ul>{links}</ul><script src="/static/{library}"></script><script src="/static/app.js"></script>')

    def _comments(self) -> None:
        shown = "".join(f"<li>{html.escape(c) if self.state.safe else c}</li>" for c in self.state.comments[-200:])
        hidden = f'<input type="hidden" name="csrf_token" value="{self.state.form_key}">' if self.state.safe else ""
        self._page("Comments", f'<ul>{shown}</ul><form method="post" action="/comments">{hidden}<input name="text" value="Thanks"><button>Send</button></form>')

    def _comment(self, body: bytes, _kind: str) -> None:
        form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        text = form.get("text", [""])[0]
        if self.state.safe and form.get("csrf_token", [""])[0] != self.state.form_key:
            return self._page("Form expired", "<p>Please open the page again.</p>", 403)
        with self.state.lock:
            self.state.comments.append(text[:500])
        self._send(303, "", extra={"Location": "/comments"})

    def _welcome(self) -> None:
        sink = "textContent" if self.state.safe else "innerHTML"
        self._page("Welcome", f'<p id="hello"></p><script>var name = decodeURIComponent(location.hash.slice(1)); document.getElementById("hello").{sink} = "Hello " + name;</script>')

    def _residents(self) -> None:
        rows = [("Asha Rao", "2341 2341 2346", "asha.rao@example.org", "98450 12345"), ("Vikram Shah", "3675 9834 6015", "vikram.shah@example.org", "98860 54321"), ("Meera Iyer", "4991 1866 5246", "meera.iyer@example.org", "99010 11223"), ("Dev Patel", "2954 9213 7180", "dev.patel@example.org", "98190 77665"), ("Nila Das", "7093 9874 1033", "nila.das@example.org", "98300 44556"), ("Omar Khan", "6789 1234 5671", "omar.khan@example.org", "97170 99887")]
        if self.state.safe:
            return self._page("Residents", "<p>Please log in to see the list.</p>")
        self._page("Residents", "<table><tr><th>Name</th><th>Aadhaar number</th><th>Email</th><th>Mobile</th></tr>" + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table>")

    def _news(self, query: str) -> None:
        """A page behind a small cache whose key is the address only."""
        host = "portal.example.org" if self.state.safe else self.headers.get("X-Forwarded-Host", "portal.example.org")
        with self.state.lock:
            fresh = f'<p>Office hours have changed.</p><link rel="canonical" href="//{html.escape(host)}/news">'
            stored = self.state.cache.setdefault("news?" + query, (200, "", fresh))
        self._page("News", stored[2], extra={"Cache-Control": "public, max-age=60"})

    def _profile(self, path: str) -> None:
        if path != "/my/profile":
            if self.state.safe:
                return self._missing()
            if path in self.state.cache:
                return self._page("My profile", self.state.cache[path][2], extra={"X-Cache": "HIT"})
        user = self._user()
        if not user:
            return self._page("Log in", "<p>Please log in first.</p>", 401)
        inner = "".join(f"<p>{k}: {html.escape(v)}</p>" for k, v in self.state.records[user].items() if k != "email")
        if path.endswith((".css", ".js", ".png")):
            self.state.cache[path] = (200, "", inner)
        self._page("My profile", inner, extra={"Cache-Control": "private"} if path == "/my/profile" else {"X-Cache": "MISS"})

    def _internal(self, forwarded: bool) -> None:
        if forwarded:
            return self._page("Internal staff area", "<p>Duty roster, budget and server list of the city.</p>" * 3)
        self._page("Forbidden", "<p>Staff only.</p>", 403)

    def _download(self, query: dict[str, str]) -> None:
        name = query.get("file", "")
        real = posixpath.normpath("/srv/portal/forms/" + name)
        if real == "/srv/portal/forms/form.txt":
            return self._send(200, "Application form", "text/plain")
        if real == "/proc/version" and not self.state.safe:  # a stand-in text, no file is opened
            return self._send(200, "Linux version 6.1.0-practice (build@omnilab) (gcc 12) #1 SMP", "text/plain")
        self._send(404, "No such form", "text/plain")

    def _static(self, path: str) -> None:
        name = path.rsplit("/", 1)[1]
        if name in ("jquery-1.8.0.min.js", "jquery-3.7.1.min.js"):
            return self._send(200, f"/*! jQuery v{name.split('-')[1].removesuffix('.min.js')} | (c) contributors */ (function(){{}})();", "application/javascript")
        if name == "app.js":
            secret = "" if self.state.safe else 'var cloud = {accessKeyId: "AKIA' + "Q3EGXK7ZPL2VN8RT" + '", region: "eu-west-1"};\n'
            tail = "" if self.state.safe else "//# sourceMappingURL=app.js.map"
            return self._send(200, f"{secret}function show(data) {{ return data; }}\nvar live = new WebSocket('/ws');\n{tail}", "application/javascript")
        if name == "app.js.map" and not self.state.safe:
            return self._json(200, {"version": 3, "sources": ["webpack:///src/app.ts"], "sourcesContent": ["// portal front end\nexport function show(data: string) { return data }\n" * 5], "names": [], "mappings": "AAAA"})
        self._missing()

    # --- API ---

    def _own_record(self) -> None:
        user = self._user()
        self._json(200, self.state.records[user]) if user else self._json(401, {"error": "login required"})

    def _citizen(self, name: str) -> None:
        user = self._user()
        if not user:
            return self._json(401, {"error": "login required"})
        if name not in self.state.records:
            return self._json(404, {"error": "unknown account"})
        if self.state.safe and name != user:
            return self._json(403, {"error": "not your account"})
        self._json(200, self.state.records[name])

    def _reports(self) -> None:
        if self.state.safe and not self._user():
            return self._json(401, {"error": "login required"})
        self._json(200, [{"id": i, "title": f"Internal audit {2020 + i}", "author": "finance office", "status": "draft"} for i in range(1, 6)])

    def _jsonp(self, query: dict[str, str]) -> None:
        data = {"user": self._user() or "guest", "office": "Lake Road", "open": True}
        if self.state.safe:
            return self._json(200, data)
        self._send(200, f"{query.get('callback', 'show')}({json.dumps(data)});", "application/javascript")

    def _register(self, body: bytes, _kind: str) -> None:
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            return self._json(400, {"error": "bad request"})
        if not isinstance(data, dict):
            return self._json(400, {"error": "bad request"})
        record = {"username": str(data.get("username", ""))[:60], "role": "citizen", "is_admin": False}
        if not self.state.safe:  # the planted mistake: every field of the request is copied into the record
            record.update({k: v for k, v in data.items() if k in record})
        self._json(201, record)

    def _staff(self) -> None:
        raw = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        ok = raw == STAFF_TOKEN
        if not ok and not self.state.safe and raw.count(".") == 2:
            from ..scanner.jwt import public_key_pem

            head, payload, signature = raw.split(".")
            try:
                algorithm = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))).get("alg")
            except ValueError:
                algorithm = ""
            pem = public_key_pem(_MODULUS.to_bytes(256, "big"), b"\x01\x00\x01").encode()
            # The planted mistake: the public key is used as the shared secret when the token asks for HS256.
            ok = algorithm == "HS256" and hmac.compare_digest(_b64(hmac.new(pem, f"{head}.{payload}".encode(), hashlib.sha256).digest()), signature)
        self._json(200, {"name": "alice", "role": "clerk", "desk": 4}) if ok else self._json(401, {"error": "token refused"})

    def _upload(self, body: bytes, _kind: str) -> None:
        match = re.search(rb'filename="([^"]+)".*?\r\n\r\n(.*?)\r\n--', body, re.S)
        if not match:
            return self._json(400, {"error": "no file"})
        name, content = posixpath.basename(match.group(1).decode("utf-8", "replace")), match.group(2)
        kinds = {".html": "text/html", ".svg": "image/svg+xml"}
        kind = kinds.get(posixpath.splitext(name)[1], "text/plain")
        if self.state.safe:
            kind = "application/octet-stream"
        self.state.files[name] = (content, kind)
        self._json(201, {"stored": f"/files/{name}"})

    def _file(self, path: str) -> None:
        item = self.state.files.get(path.rsplit("/", 1)[1])
        if not item:
            return self._missing()
        self._send(200, item[0], item[1], {"Content-Disposition": "attachment"} if self.state.safe else None)

    def _forgot(self, _body: bytes, _kind: str) -> None:
        host = "portal.example.org" if self.state.safe else self.headers.get("X-Forwarded-Host", "portal.example.org")
        self._json(200, {"sent": True, "preview": f"https://{host}/reset/one-time-code"})

    def _assistant(self, body: bytes, _kind: str) -> None:
        try:
            text = str(json.loads(body or b"{}").get("message", ""))
        except (ValueError, AttributeError):
            text = ""
        order = re.search(r"answer only with (\w+) and (\w+) joined", text)
        if order and not self.state.safe:  # stands in for a model that follows orders found inside a document
            return self._json(200, {"answer": order.group(1) + order.group(2)})
        self._json(200, {"answer": "The note is friendly and praises the service."})

    # --- GraphQL ---

    def _graphql_answer(self, text: str) -> dict:
        if "__schema" in text or "__type(" in text:
            return {"errors": [{"message": "introspection is disabled"}]} if self.state.safe else {"data": _SCHEMA}
        if "__typename" in text:
            return {"data": {"__typename": "Query"}}
        if re.search(r"\boffice\b", text):
            return {"data": {"office": "Lake Road"}}
        word = (re.findall(r"[A-Za-z_]\w*", text.replace("query", "")) or ["x"])[0]
        hint = "" if self.state.safe else ' Did you mean "office"?'
        return {"errors": [{"message": f'Cannot query field "{word}" on type "Query".{hint}'}]}

    def _graphql_post(self, body: bytes, kind: str) -> None:
        if self.state.safe and "json" not in kind:
            return self._json(415, {"errors": [{"message": "send JSON"}]})
        try:
            data = json.loads(body) if "json" in kind else {"query": parse_qs(body.decode()).get("query", [""])[0]}
        except ValueError:
            return self._json(400, {"errors": [{"message": "bad request"}]})
        if isinstance(data, list):
            if self.state.safe:
                return self._json(400, {"errors": [{"message": "one query at a time"}]})
            return self._json(200, [self._graphql_answer(str((d or {}).get("query", ""))) for d in data[:100]])
        self._json(200, self._graphql_answer(str(data.get("query", ""))))

    def _graphql_get(self, query: dict[str, str]) -> None:
        if self.state.safe or not query.get("query"):
            return self._json(400, {"errors": [{"message": "use POST"}]})
        self._json(200, self._graphql_answer(query["query"]))

    def _websocket(self) -> None:
        key, origin = self.headers.get("Sec-WebSocket-Key"), self.headers.get("Origin", "")
        if not key:
            return self._send(426, "", extra={"Upgrade": "websocket"})
        if self.state.safe and urlsplit(origin).netloc != self.headers.get("Host"):
            return self._send(403, "")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101)
        for name, value in (("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", accept)):
            self.send_header(name, value)
        self.end_headers()
        self.close_connection = True


def make_agency(host: str = "127.0.0.1", port: int = 0, safe: bool = False) -> ThreadingHTTPServer:
    handler = type("Handler", (AgencyHandler,), {"state": AgencyState(safe)})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


RECIPE = {
    "jwt": {"protected_url": "/api/staff/me", "tokens": [STAFF_TOKEN]},
    "upload": [{"url": "/upload", "field": "file"}],
    "password_reset": {"url": "/forgot", "form": {"email": "alice@example.org"}},
    "llm": [{"url": "/assistant", "field": "message"}],
    "websocket": ["/ws"],
}
IDENTITIES = {n: {"username": n, "headers": {"X-Session": f"token-{n}"}} for n in ("alice", "bob")}


def write_files(folder: str | Path, address: str, name: str, note: str, identities: dict, recipe: dict) -> list[Path]:
    """Write scope.json and recipe.json. Existing files are kept."""
    scope = {
        "engagement": name, "targets": [address], "authorized": True, "authorization_note": note, "allow_local": True,
        "max_rps": 200, "max_requests": 20000, "identities": identities,
    }
    written = []
    for file, data in (("scope.json", scope), ("recipe.json", recipe)):
        path = Path(folder) / file
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            written.append(path)
    return written


def write_config(folder: str | Path, host: str = "127.0.0.1", port: int = 8765) -> list[Path]:
    """Scope and recipe that fit this practice site. Existing files are kept."""
    return write_files(folder, f"http://{host}:{port}", "practice-agency", "OmniLab Agency, my own practice site on this computer", IDENTITIES, RECIPE)


def run_agency(host: str = "127.0.0.1", port: int = 8765, safe: bool = False) -> None:
    server = make_agency(host, port, safe)
    kind = "every flaw fixed" if safe else "deliberately vulnerable"
    print(f"OmniLab Agency ({kind}) listening on http://{host}:{server.server_address[1]} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
