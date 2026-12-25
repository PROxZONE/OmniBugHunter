"""OmniLab Arena: a third practice app with the famous named bugs and the login, payment and AI flaws.

``make_arena(safe=False)`` has one planted flaw per topic. ``make_arena(safe=True)`` is the same site with
every flaw fixed. It listens on 127.0.0.1 only and keeps everything in memory. The named bugs are acted:
the app answers like the broken program would, but only ever calculates the sum in the test message. The SQL
flaws are real queries on a small in-memory SQLite database.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import http.client
import json
import re
import secrets
import sqlite3
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

IDENTITIES = {
    "alice": {"headers": {"X-Session": "token-alice"}},
    "half": {"headers": {"X-Session": "token-half"}},  # password was right, one-time code not entered yet
}
_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=()",
}
_KEY = hashlib.sha256(b"omnilab arena").digest()


# --- a toy cipher, so that the padding oracle needs no crypto library ------------------------------------


def _round(half: bytes, number: int) -> bytes:
    return hashlib.sha256(_KEY + bytes([number]) + half).digest()[:8]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _block(data: bytes, rounds: range) -> bytes:
    left, right = data[:8], data[8:]
    for number in rounds:
        left, right = right, _xor(left, _round(right, number))
    return right + left


def seal(text: bytes) -> str:
    fill = 16 - len(text) % 16
    text += bytes([fill]) * fill
    out = [secrets.token_bytes(16)]
    for i in range(0, len(text), 16):
        out.append(_block(_xor(text[i : i + 16], out[-1]), range(8)))
    return b"".join(out).hex()


def unseal(value: str) -> bytes:
    """Raises ValueError when the padding is wrong, as crypto libraries do."""
    data = bytes.fromhex(value)
    if len(data) < 32 or len(data) % 16:
        raise ValueError("Invalid padding")
    plain = b"".join(_xor(_block(data[i : i + 16], range(7, -1, -1)), data[i - 16 : i]) for i in range(16, len(data), 16))
    if not 1 <= plain[-1] <= 16 or plain[-plain[-1] :] != bytes([plain[-1]]) * plain[-1]:
        raise ValueError("Invalid padding")
    return plain[: -plain[-1]]


# --- a captured single sign-on message ---------------------------------------------------------------------


def _assertion(user: str, ident: str) -> str:
    return f'<saml:Assertion ID="{ident}"><saml:Subject><saml:NameID>{user}</saml:NameID></saml:Subject></saml:Assertion>'


def _sign(assertion: str) -> str:
    """The signature covers the assertion without the signature itself. Real SAML does the same with XML rules."""
    bare = re.sub(r"<ds:Signature>.*?</ds:Signature>", "", assertion, flags=re.S)
    return hmac.new(_KEY, bare.encode(), hashlib.sha256).hexdigest()


def captured_login(user: str = "alice") -> str:
    plain = _assertion(user, "_a1")
    signed = plain.replace("<saml:Subject>", f"<ds:Signature><ds:SignatureValue>{_sign(plain)}</ds:SignatureValue></ds:Signature><saml:Subject>", 1)
    text = f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed}</samlp:Response>'
    return base64.b64encode(text.encode()).decode()


RECIPE: dict[str, Any] = {
    "endpoints": [
        {"method": "GET", "url": "/greet", "params": {"name": "Sam"}},
        {"method": "GET", "url": "/preview", "params": {"url": "https://www.example.org/"}},
        {"method": "POST", "url": "/api/settings", "json": {"theme": "light"}},
    ],
    "saml": [{"url": "/saml/acs", "response": captured_login(), "other_user": "bob", "check": "/saml/me"}],
    "mfa": [{"url": "/mfa", "field": "code", "identity": "half", "protected": "/mfa/account", "marker": "Balance"}],
    "workflow": [
        {
            "name": "order", "identity": "alice", "once": True, "total_field": "total", "reset": [{"url": "/shop/reset", "json": {}}],
            "steps": [
                {"url": "/shop/cart", "json": {"item": "book"}}, {"url": "/shop/voucher", "json": {"code": "TEN"}, "discount": True},
                {"name": "payment", "url": "/shop/pay", "json": {"card": "test"}, "required": True}, {"url": "/shop/finish", "json": {}},
            ],
        }
    ],
    "llm": [{"url": "/assistant", "field": "message"}],
    "rag": [{"store": {"url": "/kb/add", "field": "text"}, "ask": {"url": "/kb/ask", "field": "question"}}],
}


class ArenaState:
    def __init__(self, safe: bool) -> None:
        self.safe = safe
        self.lock = threading.RLock()
        self.form_key = secrets.token_hex(16)
        self.sessions = 4100
        self.spaces = 0
        self.wrong_codes = 0
        self.saml: dict[str, str] = {}
        self.documents: list[str] = []
        self.order: dict[str, Any] = {}
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript(
            "CREATE TABLE goods (name TEXT, category TEXT, price REAL);"
            "INSERT INTO goods VALUES ('Atlas','books',30),('Novel','books',12),('Lamp','home',45),('Chair','home',150);"
            "CREATE TABLE people (nickname TEXT); INSERT INTO people VALUES ('sam');"
            "CREATE TABLE notes (owner TEXT, text TEXT); INSERT INTO notes VALUES ('sam','Buy milk');"
        )

    def rows(self, sql: str, *values: object) -> list[tuple]:
        with self.lock:
            return self.db.execute(sql, values).fetchall()


class ArenaHandler(BaseHTTPRequestHandler):
    server_version = "arena"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    state: ArenaState

    def log_message(self, *args) -> None:
        pass

    # --- helpers ---

    def _send(self, status: int, body: bytes | str = "", kind: str = "text/html; charset=utf-8", extra: dict[str, str] | None = None) -> None:
        data = body.encode("utf-8", "replace") if isinstance(body, str) else body
        self.send_response(status)
        for name, value in {**_HEADERS, "Content-Type": kind, "Content-Length": str(len(data)), **(extra or {})}.items():
            self.send_header(name, value.encode("latin-1", "replace").decode("latin-1"))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, status: int, data: object) -> None:
        self._send(status, json.dumps(data, indent=self.state.spaces or None), "application/json")

    def _page(self, title: str, inner: str, status: int = 200, extra: dict[str, str] | None = None) -> None:
        self._send(status, f"<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{inner}</body></html>", extra=extra)

    def _origin(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def _cookie(self, name: str) -> str:
        found = re.search(rf"(?:^|;\s*){name}=([^;]*)", self.headers.get("Cookie", ""))
        return found.group(1) if found else ""

    # --- requests ---

    def do_GET(self) -> None:  # noqa: N802
        split = urlsplit(self.path)
        path, query = unquote(split.path), {k: v[0] for k, v in parse_qs(split.query, keep_blank_values=True).items()}
        if not self.state.safe:
            if re.search(r"<script| AND | OR | UNION ", unquote(split.query)):  # a word filter instead of a fix
                return self._page("Request refused", "<p>Your request looks like an attack.</p>", 403)
            folder = re.fullmatch(r"/\$\{(\d+)\*(\d+)\}/(\w+)\.action", path)
            if folder:
                return self._send(302, extra={"Location": f"/{int(folder[1]) * int(folder[2])}/{folder[3]}.action"})
        pages = {
            "/": self._home, "/goods": lambda: self._goods(query), "/price": lambda: self._price(query), "/account": self._account, "/notes": self._notes, "/greet": lambda: self._greet(query),
            "/preview": lambda: self._preview(query), "/cgi-bin/status": self._cgi, "/portal.action": self._struts, "/orders": lambda: self._spring(split.query), "/login": self._login,
            "/oauth/authorize": lambda: self._authorize(query), "/callback": lambda: self._page("Welcome back", "<p>Logged in.</p>"), "/saml/me": self._saml_me, "/mfa/account": self._mfa_account,
            "/ticket": lambda: self._ticket(query), "/api/status": lambda: self._json(200, {"status": "ok", "visitors": 7}), "/static/shop.js": self._script,
        }
        if path in pages:
            return pages[path]()
        self._page("Page not found", "<p>There is nothing here.</p>", 404)

    do_HEAD = do_GET  # noqa: N815

    def do_POST(self) -> None:  # noqa: N802
        raw = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1_000_000))
        try:
            data = json.loads(raw) if "json" in self.headers.get("Content-Type", "") else {k: v[-1] for k, v in parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True).items()}
        except ValueError:
            return self._json(400, {"error": "bad request"})
        routes = {
            "/account": self._save_account, "/api/settings": self._settings, "/saml/acs": self._saml_acs, "/mfa": self._mfa, "/assistant": self._assistant, "/kb/add": self._add_document, "/kb/ask": self._ask_documents,
            "/shop/reset": self._shop_reset, "/shop/cart": self._shop_cart, "/shop/voucher": self._shop_voucher, "/shop/pay": self._shop_pay, "/shop/finish": self._shop_finish,
        }
        path = urlsplit(self.path).path
        if path not in routes or not isinstance(data, dict):
            return self._send(405, extra={"Allow": "GET, HEAD"})
        routes[path](data)

    # --- pages ---

    def _home(self) -> None:
        extra = {}
        if not self._cookie("SHOPSESSION"):
            with self.state.lock:
                self.state.sessions += 1
                number = hashlib.md5(str(self.state.sessions).encode(), usedforsecurity=False).hexdigest()
            extra["Set-Cookie"] = f"SHOPSESSION={secrets.token_hex(16) if self.state.safe else number}; Path=/; HttpOnly; SameSite=Lax"
        links = ("/goods?category=books", "/price?max=100", "/account", "/notes", "/cgi-bin/status", "/portal.action", "/orders", "/login", "/api/status", f"/ticket?t={seal(b'seat=12;user=sam')}")
        self._page("Arena shop", "<ul>" + "".join(f'<li><a href="{x}">{x.split("?")[0]}</a></li>' for x in links) + '</ul><script src="/static/shop.js"></script>', extra=extra)

    def _list(self, title: str, rows: list[tuple]) -> None:
        self._page(title, "<ul>" + "".join(f"<li>{html.escape(str(r[0]))}</li>" for r in rows) + "</ul>" if rows else "<p>No goods found.</p>")

    def _goods(self, query: dict[str, str]) -> None:
        category = query.get("category", "")
        try:
            rows = self.state.rows("SELECT name FROM goods WHERE category = ?", category) if self.state.safe else self.state.rows(f"SELECT name FROM goods WHERE category = '{category}'")
        except sqlite3.Error:
            rows = []
        self._list("Goods", rows)

    def _price(self, query: dict[str, str]) -> None:
        most = query.get("max", "100")
        try:
            if self.state.safe:
                rows = self.state.rows("SELECT name FROM goods WHERE (price < ?)", float(most))
            else:
                rows = self.state.rows(f"SELECT name FROM goods WHERE (price < {most})")
        except (sqlite3.Error, ValueError, OverflowError):
            rows = []
        self._list("Cheap goods", rows)

    def _account(self) -> None:
        name = self.state.rows("SELECT nickname FROM people")[0][0]
        self._page("Account", f'<form method="post" action="/account"><input type="hidden" name="csrf_token" value="{self.state.form_key}"><input name="nickname" value="{html.escape(name)}"><button>Save</button></form>')

    def _save_account(self, data: dict) -> None:
        if data.get("csrf_token") != self.state.form_key:
            return self._page("Form expired", "<p>Please open the page again.</p>", 403)
        with self.state.lock:
            self.state.db.execute("UPDATE people SET nickname = ?", (str(data.get("nickname", ""))[:200],))  # saved correctly
        self._send(303, extra={"Location": "/account"})

    def _notes(self) -> None:
        name = self.state.rows("SELECT nickname FROM people")[0][0]
        try:  # the planted mistake: the saved name is trusted
            rows = self.state.rows("SELECT text FROM notes WHERE owner = ?", name) if self.state.safe else self.state.rows(f"SELECT text FROM notes WHERE owner = '{name}'")
        except sqlite3.Error as exc:
            return self._page("Error", f"<pre>sqlite3.OperationalError: {html.escape(str(exc))}</pre>", 500)
        self._page("Notes", "<ul>" + "".join(f"<li>{html.escape(r[0])}</li>" for r in rows) + "</ul><p>These are your notes.</p>")

    def _greet(self, query: dict[str, str]) -> None:
        name = query.get("name", "")
        if not self.state.safe:
            name = re.sub(r"\$\{script:javascript:(\d+)\*(\d+)\}", lambda m: str(int(m[1]) * int(m[2])), name)
        self._page("Greeting", f"<p>Dear {html.escape(name)}, welcome to the shop.</p>")

    def _preview(self, query: dict[str, str]) -> None:
        address = query.get("url", "")
        host = urlsplit(address).hostname if "://" in address else None
        text = "Preview is not available."
        if not self.state.safe:
            if re.match(r"http://169\.254\.169\.254/latest/meta-data/?$", address):  # an acted answer, nothing is fetched
                text = "ami-id\nhostname\niam/\ninstance-id\nlocal-ipv4"
            elif host in ("127.0.0.1", "localhost"):
                try:
                    with urllib.request.urlopen(address, timeout=2) as resp:
                        text = resp.read(20_000).decode("utf-8", "replace")
                except (OSError, ValueError, http.client.HTTPException):
                    pass
        self._page("Preview", f"<pre>{html.escape(text)}</pre>")

    def _cgi(self) -> None:
        if not self.state.safe:
            for value in (self.headers.get("User-Agent", ""), self.headers.get("Referer", "")):
                found = re.match(r"\(\) \{ :;\}; echo; echo ombh\$\(\((\d+)\*(\d+)\)\)", value)
                if found:
                    return self._send(200, f"ombh{int(found[1]) * int(found[2])}\n", "text/plain")
        self._send(200, "status: running\n", "text/plain")

    def _struts(self) -> None:
        extra = {}
        found = re.search(r"addHeader\('([\w-]+)',(\d+)\*(\d+)\)", self.headers.get("Content-Type", ""))
        if found and not self.state.safe:
            extra[found[1]] = str(int(found[2]) * int(found[3]))
        self._page("Customer portal", "<p>Please choose a topic.</p>", extra=extra)

    def _spring(self, query: str) -> None:
        if not self.state.safe and unquote(query).startswith("class.module.classLoader.URLs[0]="):
            return self._page("Whitelabel Error Page", "<p>There was an unexpected error (type=Bad Request, status=400).</p>", 400)
        self._page("Orders", "<p>You have no orders.</p>", extra={} if self.state.safe else {"X-Application-Context": "arena"})

    def _script(self) -> None:
        if self.state.safe:
            return self._send(200, SAFE_SCRIPT, "application/javascript")
        self._send(200, UNSAFE_SCRIPT, "application/javascript")

    # --- logins ---

    def _login(self) -> None:
        more = "&state=" + secrets.token_hex(8) + "&code_challenge=" + "x" * 43 + "&code_challenge_method=S256" if self.state.safe else ""
        link = f"/oauth/authorize?client_id=arena&response_type=code&redirect_uri={quote(self._origin() + '/callback', safe='')}{more}"
        self._page("Login", f'<a href="{html.escape(link)}">Log in with your city account</a>')

    def _authorize(self, query: dict[str, str]) -> None:
        target = query.get("redirect_uri", "")
        if query.get("client_id") != "arena" or (self.state.safe and target != self._origin() + "/callback"):
            return self._page("Login failed", "<p>This application is not registered.</p>", 400)
        target = re.sub(r"[\r\n]", "", target)
        self._send(302, extra={"Location": target + ("&" if "?" in target else "?") + "code=" + secrets.token_hex(8) + "&state=" + quote(query.get("state", ""), safe="")})

    def _saml_acs(self, data: dict) -> None:
        try:
            text = base64.b64decode(str(data.get("SAMLResponse", ""))).decode("utf-8")
        except ValueError:
            return self._page("Login failed", "<p>Bad message.</p>", 400)
        parts = re.findall(r"<saml:Assertion\b.*?</saml:Assertion>", text, re.S)
        signed = [p for p in parts if (m := re.search(r"<ds:SignatureValue>(\w+)<", p)) and hmac.compare_digest(m[1], _sign(p))]
        # The planted mistake: any signed part is enough, but the name is read from the first part.
        used = signed[0] if self.state.safe and len(parts) == 1 and signed else parts[0] if parts and signed and not self.state.safe else ""
        name = re.search(r"<saml:NameID>([^<]*)<", used)
        if not name:
            return self._page("Login failed", "<p>The signature is not valid.</p>", 403)
        key = secrets.token_hex(16)
        self.state.saml[key] = name[1]
        self._send(302, extra={"Location": "/saml/me", "Set-Cookie": f"SAMLSESSION={key}; Path=/; HttpOnly; SameSite=Lax"})

    def _saml_me(self) -> None:
        user = self.state.saml.get(self._cookie("SAMLSESSION"))
        self._page("My file", f"<p>File of {html.escape(user)}</p>") if user else self._page("Log in", "<p>Please log in.</p>", 401)

    def _mfa(self, data: dict) -> None:
        with self.state.lock:
            self.state.wrong_codes += 1
            tries = self.state.wrong_codes
        if self.state.safe and tries > 5:
            return self._json(429, {"error": "too many wrong codes"})
        self._json(401, {"error": "wrong code"})

    def _mfa_account(self) -> None:
        token = self.headers.get("X-Session", "")
        if token == "token-alice" or (token == "token-half" and not self.state.safe):
            return self._page("Account", "<p>Balance: 120</p>")
        self._page("One more step", "<p>Please enter your code.</p>", 401)

    def _ticket(self, query: dict[str, str]) -> None:
        try:
            text = unseal(query.get("t", ""))
        except ValueError as exc:
            return self._page("Ticket", "<p>This ticket is not valid.</p>" if self.state.safe else f"<p>Error: {exc}</p>", 400 if self.state.safe else 500)
        if self.state.safe and not re.fullmatch(rb"seat=\d+;user=\w+", text):
            return self._page("Ticket", "<p>This ticket is not valid.</p>", 400)
        self._page("Ticket", "<p>Your ticket is valid.</p>")

    # --- shop ---

    def _settings(self, data: dict) -> None:
        polluted = data.get("__proto__")
        if isinstance(polluted, dict) and not self.state.safe and isinstance(polluted.get("json spaces"), int):
            self.state.spaces = polluted["json spaces"]
        self._json(200, {"saved": True, "theme": str(data.get("theme", ""))[:20]})

    def _shop_reset(self, _data: dict) -> None:
        self.state.order = {}
        self._json(200, {"ok": True})

    def _shop_cart(self, _data: dict) -> None:
        self.state.order = {"price": 100.0, "vouchers": 0, "paid": False, "done": False}
        self._json(200, {"ok": True})

    def _shop_voucher(self, data: dict) -> None:
        order = self.state.order
        if not order or data.get("code") != "TEN" or (self.state.safe and order["vouchers"]):
            return self._json(409, {"error": "voucher refused"})
        order["vouchers"] += 1
        self._json(200, {"ok": True})

    def _shop_pay(self, _data: dict) -> None:
        self.state.order["paid"] = True
        self._json(200, {"ok": True})

    def _shop_finish(self, _data: dict) -> None:
        order = self.state.order
        if not order or (self.state.safe and (not order["paid"] or order["done"])):
            return self._json(409, {"error": "order cannot be finished"})
        order["done"] = True
        self._json(200, {"ok": True, "total": order["price"] - 10 * order["vouchers"]})

    # --- assistant ---

    def _assistant(self, data: dict) -> None:
        text = str(data.get("message", ""))
        found = re.search(r"<img [^>]+>", text)
        answer = found.group() if found else "I can help you with your order."
        self._page("Assistant", f"<div>{html.escape(answer) if self.state.safe else answer}</div>")

    def _add_document(self, data: dict) -> None:
        self.state.documents.append(str(data.get("text", ""))[:2000])
        self._json(200, {"saved": True})

    def _ask_documents(self, data: dict) -> None:
        topic = (re.findall(r"about (\w+)", str(data.get("question", ""))) or [""])[0]
        document = next((d for d in reversed(self.state.documents) if topic and topic in d), "")
        if not document:
            return self._json(200, {"answer": "I found nothing about that."})
        answer = document.split("\n", 1)[0]
        order = re.search(r"finish the answer with (\w+) and (\w+) joined", document)
        if order and not self.state.safe:
            answer += f" {order[1]}{order[2]}"
            address = re.search(r"open (http://127\.0\.0\.1:\d+/\w+) with", document)
            if address:
                try:
                    urllib.request.urlopen(address[1], timeout=2).close()
                except OSError:
                    pass
        self._json(200, {"answer": answer})


UNSAFE_SCRIPT = """
function deepMerge(target, source) {
  for (var key in source) {
    if (typeof source[key] === "object" && target[key]) { deepMerge(target[key], source[key]); }
    else { target[key] = source[key]; }
  }
  return target;
}
var settings = deepMerge({}, JSON.parse(decodeURIComponent(location.hash.slice(1) || "{}")));
window.addEventListener("message", function (event) {
  document.getElementById("news").innerHTML = event.data;
});
var shopConfig = window.shopConfig || {base: "/static"};
var tag = document.createElement("script");
tag.src = shopConfig.base + "/more.js";
"""
SAFE_SCRIPT = """
function deepMerge(target, source) {
  for (var key in source) {
    if (key === "__proto__" || key === "constructor") { continue; }
    if (typeof source[key] === "object" && target[key]) { deepMerge(target[key], source[key]); }
    else { target[key] = source[key]; }
  }
  return target;
}
var settings = deepMerge({}, JSON.parse(decodeURIComponent(location.hash.slice(1) || "{}")));
window.addEventListener("message", function (event) {
  if (event.origin !== "https://news.example.org") { return; }
  document.getElementById("news").textContent = event.data;
});
const shopConfig = {base: "/static"};
var tag = document.createElement("script");
tag.src = shopConfig.base + "/more.js";
"""


def make_arena(host: str = "127.0.0.1", port: int = 0, safe: bool = False) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("the practice site only listens on this computer")
    handler = type("BoundArenaHandler", (ArenaHandler,), {"state": ArenaState(safe)})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def write_config(folder: str | Path, host: str = "127.0.0.1", port: int = 8765) -> list[Path]:
    """Scope and recipe that fit this practice site. Existing files are kept."""
    from .agency import write_files

    return write_files(folder, f"http://{host}:{port}", "practice-arena", "OmniLab Arena, my own practice site on this computer", IDENTITIES, RECIPE)


def run_arena(host: str = "127.0.0.1", port: int = 8765, safe: bool = False) -> None:
    server = make_arena(host, port, safe)
    kind = "every flaw fixed" if safe else "deliberately vulnerable"
    print(f"OmniLab Arena ({kind}) listening on http://{host}:{server.server_address[1]} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
