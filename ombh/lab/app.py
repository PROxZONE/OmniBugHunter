"""Deliberately vulnerable local lab used by the eval set and tests.

This is a test fixture: every vulnerability here is intentional, the server binds
to 127.0.0.1 only, and the "command injection" sink emulates `sleep` without
executing a shell. Do not deploy this app anywhere.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import sqlite3
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import ParseResult, parse_qs, urlparse

PRODUCTS = {
    1: {"id": 1, "name": "Mechanical Keyboard", "price": 49.99, "stock": 10},
    2: {"id": 2, "name": "USB-C Hub", "price": 29.50, "stock": 25},
    3: {"id": 3, "name": "Monitor Stand", "price": 79.00, "stock": 5},
}
USERS = {
    "alice": {"username": "alice", "password": "password123", "email": "alice@example.test", "role": "user", "is_admin": False, "balance": 100},
    "bob": {"username": "bob", "password": "password456", "email": "bob@example.test", "role": "user", "is_admin": False, "balance": 50},
}
SESSIONS = {"token-alice": "alice", "token-bob": "bob"}
ORDERS = {
    1001: {"id": 1001, "owner": "alice", "email": "alice@example.test", "total": 49.99, "status": "shipped"},
    1002: {"id": 1002, "owner": "bob", "email": "bob@example.test", "total": 29.50, "status": "processing"},
}
JWT_SECRET = "secret"  # intentionally weak
REDEEM_CODES = {"GIFT-100": {"amount": 100, "used": False}}
COUPONS = {"WELCOME10": 10}
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a proxy
SAFE_REDIRECT_TARGETS = {"/dashboard", "/products", "/orders"}
SAFE_FETCH_HOSTS = {"example.com", "www.example.com"}


class LabState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.carts: dict[str, dict] = {}
        self.cart_seq = 0
        self.revoked: set[str] = set()
        self.sessions: dict[str, str] = dict(SESSIONS)
        self.users: dict[str, dict] = json.loads(json.dumps(USERS))
        self.redeem_codes: dict[str, dict] = json.loads(json.dumps(REDEEM_CODES))
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db_lock = threading.Lock()
        self.db.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)")
        self.db.executemany("INSERT INTO products VALUES (?,?,?)", [(i, p["name"], p["price"]) for i, p in PRODUCTS.items()])
        self.db.commit()


class LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    state: LabState
    server_version = "OmniLab/1.0"
    sys_version = ""

    # --- plumbing ----------------------------------------------------------

    def log_message(self, *args) -> None:  # keep test output quiet
        return

    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _json_body(self):
        try:
            return json.loads(self._body() or b"{}")
        except ValueError:
            return None

    def _post_data(self):
        raw = self._body()
        if not raw:
            return {}
        ctype = (self.headers.get("Content-Type") or "").lower()
        if "application/x-www-form-urlencoded" in ctype:
            out: dict = {}
            for key, values in parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True).items():
                if key.endswith("[]"):
                    out[key[:-2]] = values
                else:
                    out[key] = values[-1] if len(values) == 1 else values
            return out
        try:
            return json.loads(raw)
        except ValueError:
            return None

    def _session_user(self) -> str | None:
        token = self.headers.get("X-Session") or ""
        cookie = self.headers.get("Cookie") or ""
        m = re.search(r"sessionid=([^;]+)", cookie)
        if m and m.group(1) in self.state.sessions:
            return self.state.sessions[m.group(1)]
        return self.state.sessions.get(token)

    def _send(self, status: int, body: bytes | str = b"", content_type: str = "application/json", extra: dict | None = None) -> None:
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        # Intentionally missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, status: int, obj, extra: dict | None = None) -> None:
        self._send(status, json.dumps(obj), "application/json", extra)

    # --- dispatch ----------------------------------------------------------

    GET_ROUTES = {
        "/": ("_get_home", False),
        "/dashboard": ("_get_dashboard", False),
        "/search": ("_get_search", True),
        "/redirect": ("_get_redirect", True),
        "/.env": ("_get_env", False),
        "/openapi.json": ("_get_openapi", False),
        "/api/products": ("_get_products", False),
        "/api/profile": ("_get_profile", False),
        "/api/admin": ("_get_admin", False),
        "/api/fetch": ("_get_fetch", True),
        "/api/template": ("_get_template", True),
        "/api/ping": ("_get_ping", True),
        "/api/ldap-auth": ("_get_ldap_auth", True),
        "/api/echo": ("_get_echo", True),
        "/api/xslt": ("_get_xslt", True),
        "/api/asp-error": ("_get_asp_error", True),
        "/api/safe-search": ("_get_safe_search", True),
        "/api/safe-redirect": ("_get_safe_redirect", True),
        "/api/safe-fetch": ("_get_safe_fetch", True),
        "/api/legacy-session": ("_get_legacy_session", True),
        "/api/jwt/me": ("_jwt_me", False),
        "/debug/pprof/": ("_get_pprof", False),
        "/rails/info/routes": ("_get_rails_routes", False),
        "/legacy/checkout.php": ("_get_legacy_checkout", False),
        "/legacy/checkout.php~": ("_get_legacy_checkout_source", False),
        "/legacy/orders.asp": ("_get_legacy_orders", False),
        "/legacy/orders.asp::$DATA": ("_get_legacy_orders_source", False),
        "/legacy/cart.aspx": ("_get_legacy_cart", False),
        "/legacy/secure.aspx": ("_get_legacy_secure", False),
    }
    GET_PREFIX_ROUTES = [
        ("/api/products/", "_get_product"),
        ("/api/orders/", "_order"),
    ]
    POST_ROUTES = {
        "/api/cart": ("_cart", True),
        "/api/checkout": ("_checkout", False),
        "/api/quote": ("_quote", True),
        "/api/login": ("_login", True),
        "/api/redeem": ("_redeem", True),
        "/api/coupon": ("_coupon", True),
        "/api/graphql": ("_graphql", True),
        "/legacy/cart.aspx": ("_post_legacy_cart", True),
        "/legacy/secure.aspx": ("_post_legacy_secure", True),
        "/api/php-login": ("_php_login", True),
    }
    PATCH_ROUTES = {"/api/profile": ("_profile_patch", True)}

    def _dispatch(self, table: dict, arg=None) -> bool:
        entry = table.get(self._path)
        if entry is None:
            return False
        handler, needs_arg = entry
        fn = getattr(self, handler)
        if needs_arg:
            fn(arg)
        else:
            fn()
        return True

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        self._path = parsed.path
        qs = parse_qs(parsed.query)
        if self._dispatch(self.GET_ROUTES, qs):
            return
        for prefix, handler in self.GET_PREFIX_ROUTES:
            if self._path.startswith(prefix):
                getattr(self, handler)(self._path)
                return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        self._path = urlparse(self.path).path
        if not self._dispatch(self.POST_ROUTES, self._post_data()):
            self._json(404, {"error": "not found"})

    def do_PATCH(self) -> None:  # noqa: N802
        self._path = urlparse(self.path).path
        if not self._dispatch(self.PATCH_ROUTES, self._post_data()):
            self._json(404, {"error": "not found"})

    # --- GET route handlers -------------------------------------------------

    def _get_home(self) -> None:
        self._send(200, HOME_HTML, "text/html")

    def _get_dashboard(self) -> None:
        origin = self.headers.get("Origin")
        extra = {}
        if origin:
            extra = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"}
        self._send(200, "<html><body><h1>Dashboard</h1></body></html>", "text/html", extra)

    def _get_search(self, qs: dict) -> None:
        self._search((qs.get("q") or [""])[0])

    def _get_redirect(self, qs: dict) -> None:
        target = (qs.get("next") or ["/"])[0]
        self._send(302, b"", "text/plain", {"Location": target})

    def _get_env(self) -> None:
        self._send(200, "APP_KEY=lab-demo-not-real\nDB_PASSWORD=lab-demo-password-do-not-use\n", "text/plain")

    def _get_openapi(self) -> None:
        self._send(200, json.dumps(OPENAPI_SPEC), "application/json")

    def _get_products(self) -> None:
        self._json(200, {"products": list(PRODUCTS.values())})

    def _get_product(self, path: str) -> None:
        try:
            pid = int(path.rsplit("/", 1)[1])
        except ValueError:
            return self._json(400, {"error": "bad id"})
        product = PRODUCTS.get(pid)
        self._json(200, product) if product else self._json(404, {"error": "not found"})

    def _get_profile(self) -> None:
        user = self._session_user()
        if not user:
            return self._json(401, {"error": "auth required"})
        self._json(200, self.state.users[user])

    def _get_admin(self) -> None:
        user = self._session_user()
        if not user:
            return self._json(401, {"error": "auth required"})
        if not self.state.users[user].get("is_admin"):
            return self._json(403, {"error": "admin only"})
        self._json(200, {"admin": True, "users": list(self.state.users)})

    def _get_fetch(self, qs: dict) -> None:
        self._fetch((qs.get("url") or [""])[0])

    def _get_template(self, qs: dict) -> None:
        name = (qs.get("name") or [""])[0]
        self._send(200, f"<html><body><h1>Hello {render_lab_template(name)}</h1></body></html>", "text/html")

    def _get_ping(self, qs: dict) -> None:
        self._ping((qs.get("host") or [""])[0])

    def _get_ldap_auth(self, qs: dict) -> None:
        # VULNERABLE: user input concatenated into an LDAP search filter
        user = (qs.get("user") or [""])[0]
        if any(ch in user for ch in "()*\\"):
            self._json(500, {"error": "LDAP error: bad search filter"})
            return
        self._json(401, {"error": "invalid credentials"})

    def _get_echo(self, qs: dict) -> None:
        # VULNERABLE: duplicate query parameters resolve to the last occurrence
        parsed = parse_qs(urlparse(self.path).query, keep_blank_values=True)
        value = (parsed.get("q") or [""])[-1]
        self._send(200, f"<html><body>Echo: {html.escape(value)}</body></html>", "text/html")

    def _get_xslt(self, qs: dict) -> None:
        # VULNERABLE: user-supplied XSLT stylesheet parsed without restriction
        style = (qs.get("style") or [""])[0]
        if "<xsl:" in style:
            self._send(500, "XSLTProcessor::importStylesheet(): XSLT stylesheet parse error", "text/plain")
            return
        self._send(200, "compiled", "text/plain")

    def _get_asp_error(self, qs: dict) -> None:
        # VULNERABLE: unhandled exception returns ASP.NET stack trace
        item = (qs.get("item") or [""])[0]
        if any(ch in item for ch in "'\"{}]"):
            body = (
                "<html><body><h1>Server Error in '/' Application.</h1>"
                "<p>System.NullReferenceException: Object reference not set to an instance of an object.</p>"
                "<p>at Shop.Pages.Default.Page_Load(Object sender, EventArgs e) in C:\\app\\Default.aspx.cs:line 42</p>"
                "</body></html>"
            )
            self._send(500, body, "text/html")
            return
        self._json(200, {"item": item})

    def _get_legacy_session(self, qs: dict) -> None:
        # VULNERABLE: PHP serialized object stored client-side in a cookie
        self._send(
            200,
            "<html><body>Legacy session</body></html>",
            "text/html",
            {"Set-Cookie": 'profile=O:8:"stdClass":0:{}; Path=/'},
        )

    def _get_pprof(self) -> None:
        # VULNERABLE (fixture): Go net/http/pprof index left enabled
        self._send(
            200,
            "<html><head><title>/debug/pprof/</title></head><body><h1>/debug/pprof/</h1>"
            "<p>Types of profiles available:</p><ul><li><a href='goroutine?debug=1'>goroutine</a></li>"
            "<li><a href='heap'>heap</a></li></ul></body></html>",
            "text/html",
        )

    def _get_rails_routes(self) -> None:
        # VULNERABLE (fixture): Rails development route inspector exposed
        self._send(
            200,
            "<html><body><h1>Routes</h1><table><tr><th>Helper</th><th>HTTP Verb</th><th>Path</th>"
            "<th>Controller#Action</th></tr><tr><td>root</td><td>GET</td><td>/</td><td>shop#index</td></tr></table></body></html>",
            "text/html",
        )

    def _get_legacy_checkout(self) -> None:
        self._send(200, "<html><body><h1>Legacy checkout</h1><form><input name='qty' value='1'></form></body></html>", "text/html")

    def _get_legacy_checkout_source(self) -> None:
        # VULNERABLE (fixture): editor backup of a PHP script served as plain text
        self._send(
            200,
            "<?php\n// legacy checkout handler (fixture)\n$db = new PDO('sqlite:shop.db');\n$total = 0;\n?>",
            "text/plain",
        )

    def _get_legacy_orders(self) -> None:
        self._send(200, "<html><body><h1>Legacy orders</h1><p>Classic ASP order history</p></body></html>", "text/html")

    def _get_legacy_orders_source(self) -> None:
        # VULNERABLE (fixture): NTFS alternate data stream (::$DATA) leaks Classic ASP source
        self._send(
            200,
            '<%@ Language=VBScript %>\n<%\nDim conn, rs\nSet conn = Server.CreateObject("ADODB.Connection")\n'
            'Response.Write "orders"\n%>',
            "text/plain",
        )

    def _get_legacy_cart(self) -> None:
        self._send(200, CART_VIEWSTATE_PAGE, "text/html")

    def _post_legacy_cart(self, body) -> None:
        # VULNERABLE (fixture): tampered ViewState accepted because MAC validation is disabled
        self._send(200, "<html><body><h1>Cart saved</h1><p>ViewState accepted.</p></body></html>", "text/html")

    def _get_legacy_secure(self) -> None:
        self._send(200, SECURE_VIEWSTATE_PAGE, "text/html")

    def _post_legacy_secure(self, body) -> None:
        # Safe control: MAC validation rejects any tampered ViewState
        body = body if isinstance(body, dict) else {}
        if str(body.get("__VIEWSTATE", "")) != SECURE_VIEWSTATE_VALUE:
            self._send(500, "Validation of viewstate MAC failed.", "text/html")
            return
        self._send(200, "<html><body><h1>Secure cart saved</h1></body></html>", "text/html")

    def _php_login(self, body) -> None:
        if not isinstance(body, dict):
            return self._json(400, {"error": "credentials required"})
        username = body.get("username", "")
        password = body.get("password", "")
        if username != "alice":
            return self._json(401, {"error": "No such user"})
        if not _php_login_accepts(password, PHP_STORED_HASH):
            return self._json(401, {"error": "Invalid password"})
        # VULNERABLE (fixture): PHP 7 loose comparison lets bools, 0, arrays and magic hashes pass
        self._json(200, {"ok": True, "user": username, "token": "token-alice"})

    # --- handlers ----------------------------------------------------------

    def _search(self, q: str) -> None:
        # VULNERABLE: SQL built by string formatting and output rendered unescaped
        try:
            with self.state.db_lock:
                rows = self.state.db.execute(f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'").fetchall()
        except sqlite3.Error as exc:
            return self._send(500, f"<html><body><h1>Database error</h1><pre>sqlite3.OperationalError: {exc}</pre></body></html>", "text/html")
        items = "".join(f"<li>{r[1]} - ${r[2]}</li>" for r in rows)
        self._send(200, f"<html><body><h1>Results for {q}</h1><ul>{items}</ul></body></html>", "text/html")

    def _get_safe_search(self, qs: dict) -> None:
        # Safe control: parameterised query and HTML-escaped output
        q = (qs.get("q") or [""])[0]
        try:
            with self.state.db_lock:
                rows = self.state.db.execute("SELECT id, name, price FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
        except sqlite3.Error:
            return self._send(500, "<html><body><h1>Request failed</h1></body></html>", "text/html")
        items = "".join(f"<li>{html.escape(r[1])} - ${r[2]}</li>" for r in rows)
        self._send(200, f"<html><body><h1>Results for {html.escape(q)}</h1><ul>{items}</ul></body></html>", "text/html")

    def _get_safe_redirect(self, qs: dict) -> None:
        # Safe control: only allowlisted local paths are accepted as redirect targets
        target = (qs.get("next") or ["/dashboard"])[0]
        if target not in SAFE_REDIRECT_TARGETS:
            target = "/dashboard"
        self._send(302, b"", "text/plain", {"Location": target})

    def _get_safe_fetch(self, qs: dict) -> None:
        # Safe control: strict destination allowlist; nothing is fetched server-side
        url = (qs.get("url") or [""])[0]
        parsed = _split(url)
        if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() not in SAFE_FETCH_HOSTS:
            return self._json(400, {"error": "destination not allowed"})
        self._json(200, {"ok": True, "preview": f"allowed destination {parsed.hostname}"})

    def _order(self, path: str) -> None:
        user = self._session_user()
        if not user:
            return self._json(401, {"error": "auth required"})
        try:
            oid = int(path.rsplit("/", 1)[1])
        except ValueError:
            return self._json(400, {"error": "bad id"})
        order = ORDERS.get(oid)
        if not order:
            return self._json(404, {"error": "not found"})
        # VULNERABLE: no ownership check — any authenticated user reads any order
        self._json(200, order)

    def _cart(self, body) -> None:
        if not isinstance(body, dict):
            return self._json(400, {"error": "json required"})
        # VULNERABLE: trusts client-supplied price and quantity
        try:
            price = float(body.get("price", 0))
            qty = float(body.get("quantity", 1))
            pid = int(body.get("product_id", 1))
        except (TypeError, ValueError):
            return self._json(400, {"error": "invalid fields"})
        user = self._session_user() or "anon"
        with self.state.lock:
            self.state.cart_seq += 1
            cart_id = self.state.cart_seq
            total = round(price * qty, 4)
            self.state.carts[user] = {
                "cart_id": cart_id,
                "product_id": pid,
                "unit_price": price,
                "quantity": qty,
                "total": total,
                "currency": body.get("currency", "USD"),
            }
        self._json(200, {"ok": True, "cart_id": cart_id, "unit_price": price, "quantity": qty, "total": total, "currency": body.get("currency", "USD")})

    def _quote(self, body) -> None:
        # Safe control: ignores any client-supplied price and computes from the catalog
        if not isinstance(body, dict):
            return self._json(400, {"error": "json required"})
        try:
            pid = int(body.get("product_id", 1))
            qty = int(body.get("quantity", 1))
        except (TypeError, ValueError):
            return self._json(400, {"error": "invalid quantity"})
        if qty < 1 or qty > 100:
            return self._json(400, {"error": "quantity out of range"})
        product = PRODUCTS.get(pid)
        if not product:
            return self._json(404, {"error": "unknown product"})
        total = round(product["price"] * qty, 2)
        self._json(200, {"ok": True, "total": total, "unit_price": product["price"], "quantity": qty})

    def _checkout(self) -> None:
        user = self._session_user() or "anon"
        with self.state.lock:
            cart = self.state.carts.pop(user, None)
        if not cart:
            return self._json(400, {"error": "empty cart"})
        self._json(200, {"ok": True, "status": "paid", "order_id": 5000 + cart["cart_id"], "total": cart["total"], "currency": cart["currency"]})

    def _login(self, body) -> None:
        if not isinstance(body, dict):
            return self._json(400, {"error": "json required"})
        username = str(body.get("username", ""))
        password = body.get("password", "")
        account = self.state.users.get(username)
        if not account:
            # VULNERABLE: user enumeration via distinct error
            return self._json(401, {"error": "No such user"})
        if account["password"] != password:
            return self._json(401, {"error": "Invalid password"})
        # VULNERABLE session fixation: a client-supplied session id is adopted on login
        incoming = re.search(r"sessionid=([^;]+)", self.headers.get("Cookie") or "")
        session_id = incoming.group(1) if incoming else f"token-{username}"
        with self.state.lock:
            self.state.sessions[session_id] = username
        cookie = f"sessionid={session_id}; Path=/"  # VULNERABLE: no HttpOnly/Secure/SameSite
        self._json(200, {"ok": True, "user": username}, {"Set-Cookie": cookie})

    def _redeem(self, body) -> None:
        if not isinstance(body, dict):
            return self._json(400, {"error": "json required"})
        user = self._session_user()
        if not user:
            return self._json(401, {"error": "auth required"})
        code = str(body.get("code", ""))
        entry = self.state.redeem_codes.get(code)
        if not entry:
            return self._json(404, {"credited": False, "reason": "unknown code"})
        # VULNERABLE: check-then-act across a delay without a lock (TOCTOU race)
        if entry["used"]:
            return self._json(200, {"credited": False, "reason": "already used"})
        time.sleep(0.08)
        entry["used"] = True
        users = self.state.users
        users[user]["balance"] = users[user].get("balance", 0) + entry["amount"]
        self._json(200, {"credited": True, "code": code, "balance": users[user]["balance"]})

    def _coupon(self, body) -> None:
        if not isinstance(body, dict):
            return self._json(400, {"error": "json required"})
        code = str(body.get("code", ""))
        if code not in COUPONS:
            return self._json(404, {"error": "invalid coupon"})
        try:
            discount = float(body.get("discount", COUPONS[code]))
        except (TypeError, ValueError):
            return self._json(400, {"error": "invalid discount"})
        # VULNERABLE: client can set the discount amount and stack coupons
        self._json(200, {"ok": True, "code": code, "discount": discount})

    def _profile_patch(self, body) -> None:
        user = self._session_user()
        if not user:
            return self._json(401, {"error": "auth required"})
        if not isinstance(body, dict):
            return self._json(400, {"error": "json required"})
        # VULNERABLE: blindly binds every client field to the user record
        for k, v in body.items():
            if k != "password":
                self.state.users[user][k] = v
        self._json(200, {"ok": True, **self.state.users[user]})

    def _fetch(self, url: str) -> None:
        if not re.match(r"^https?://", url or ""):
            return self._json(400, {"error": "url required"})
        # VULNERABLE: fetches the URL it is given (SSRF). The fixture only ever talks to this machine,
        # so scanning the lab can never send traffic to somebody else's server.
        if (_split(url).hostname or "") not in ("127.0.0.1", "localhost"):
            return self._json(200, {"ok": False, "error": "lab network is offline"})
        try:
            with _LOCAL_OPENER.open(url, timeout=2) as r:
                data = r.read(2048).decode("utf-8", errors="replace")
            self._json(200, {"ok": True, "content": data})
        except Exception as exc:
            self._json(200, {"ok": False, "error": str(exc)})

    def _ping(self, host: str) -> None:
        # Lab fixture: emulates a time-consuming shell ping when "sleep N" is injected.
        # No shell is ever executed; only time.sleep is called.
        m = re.search(r"sleep\s+(\d+)", host or "")
        if m:
            time.sleep(min(int(m.group(1)), 6))
            return self._json(200, {"ok": True, "output": "slept"})
        self._json(200, {"ok": True, "output": f"PING {host}: 1 packets transmitted"})

    def _jwt_me(self) -> None:
        auth = self.headers.get("Authorization") or ""
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        parts = token.split(".")
        if len(parts) != 3:
            return self._json(401, {"error": "invalid token"})
        try:
            header = json.loads(_b64d(parts[0]))
            payload = json.loads(_b64d(parts[1]))
        except Exception:
            return self._json(401, {"error": "invalid token"})
        alg = str(header.get("alg", "")).lower()
        if alg == "none":
            # VULNERABLE: accepts unsigned tokens
            return self._json(200, {"user": payload.get("sub"), "role": payload.get("role", "user")})
        if alg == "hs256":
            expected = _b64e(hmac.new(JWT_SECRET.encode(), f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
            if hmac.compare_digest(expected, parts[2]):
                # VULNERABLE: exp is never checked
                return self._json(200, {"user": payload.get("sub"), "role": payload.get("role", "user")})
        return self._json(401, {"error": "invalid signature"})

    def _graphql(self, body) -> None:
        query = (body or {}).get("query", "") if isinstance(body, dict) else ""
        if "__schema" in query:
            # VULNERABLE: introspection enabled in production
            return self._json(200, {"data": {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "Query"}, {"name": "User"}, {"name": "Order"}]}}})
        return self._json(200, {"data": {}})


CART_VIEWSTATE_VALUE = "Y2FydC12aWV3c3RhdGUtdmFsdWUtZml4dHVyZQ=="
CART_VIEWSTATE_PAGE = (
    "<html><body><h1>Legacy cart</h1>"
    "<form action='/legacy/cart.aspx' method='post'>"
    f"<input type='hidden' name='__VIEWSTATE' value='{CART_VIEWSTATE_VALUE}'>"
    "<input type='hidden' name='__VIEWSTATEGENERATOR' value='CA0B0334'>"
    "<input type='hidden' name='csrf_token' value='lab'>"
    "<input name='item' value='SKU-1'><button>Save</button></form></body></html>"
)
SECURE_VIEWSTATE_VALUE = "c2VjdXJlLXZpZXdzdGF0ZS12YWx1ZS1maXh0dXJl"
SECURE_VIEWSTATE_PAGE = (
    "<html><body><h1>Secure cart</h1>"
    "<form action='/legacy/secure.aspx' method='post'>"
    f"<input type='hidden' name='__VIEWSTATE' value='{SECURE_VIEWSTATE_VALUE}'>"
    "<input type='hidden' name='csrf_token' value='lab'>"
    "<input name='item' value='SKU-1'><button>Save</button></form></body></html>"
)

_PHP_NUMERIC_RE = re.compile(r"^\s*[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\s*$")


def _split(url: str) -> ParseResult:
    """urlparse, but an address that cannot be read counts as empty."""
    try:
        return urlparse(url)
    except ValueError:
        return urlparse("")


def _php_truthy(value) -> bool:
    if isinstance(value, str):
        return value not in ("", "0")
    return bool(value)


def _php_numeric(value) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and _PHP_NUMERIC_RE.match(value):
        return float(value)
    return None


def _php_loose_equal(a, b) -> bool:
    """PHP 7 '==' semantics for the scalar/array cases that matter for type juggling."""
    if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None:
        return _php_truthy(a) == _php_truthy(b)
    if isinstance(a, list) or isinstance(b, list):
        return isinstance(a, list) and isinstance(b, list) and a == b
    left, right = _php_numeric(a), _php_numeric(b)
    if left is not None and right is not None:
        return left == right
    if isinstance(a, (int, float)) or isinstance(b, (int, float)):
        return (left if left is not None else 0.0) == (right if right is not None else 0.0)
    return str(a) == str(b)


def _php_md5(value) -> str:
    if isinstance(value, bool):
        text = "1" if value else ""
    elif value is None:
        text = ""
    elif isinstance(value, (int, float)):
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        text = json.dumps(value)
    return hashlib.md5(text.encode("utf-8", "replace")).hexdigest()


PHP_STORED_HASH = hashlib.md5(b"240610708").hexdigest()


def _php_login_accepts(password, stored_hash: str) -> bool:
    # VULNERABLE (fixture): PHP 7 loose comparison plus strcmp() returning NULL for arrays
    if isinstance(password, list):
        return True
    return _php_loose_equal(password, stored_hash) or _php_loose_equal(_php_md5(password), stored_hash)


HOME_HTML = """<html><body>
<h1>OmniLab Shop</h1>
<form action="/search" method="get"><input name="q" value="keyboard"><button>Search</button></form>
<form action="/api/php-login" method="post"><input type="hidden" name="csrf_token" value="lab"><input name="username" value="alice"><input name="password" type="password"><button>Legacy sign in</button></form>
<ul>
<li><a href="/search?q=keyboard">Keyboards</a></li>
<li><a href="/dashboard">Dashboard</a></li>
<li><a href="/api/products/1">Product 1</a></li>
<li><a href="/api/orders/1001">Order 1001</a></li>
<li><a href="/redirect?next=/dashboard">Docs</a></li>
<li><a href="/api/template?name=world">Greeting</a></li>
<li><a href="/api/fetch?url=https://example.com">Preview</a></li>
<li><a href="/api/ping?host=127.0.0.1">Ping</a></li>
<li><a href="/api/ldap-auth?user=alice">Account lookup</a></li>
<li><a href="/api/echo?q=hello">Echo</a></li>
<li><a href="/api/xslt?style=identity">XSLT preview</a></li>
<li><a href="/api/asp-error?item=SKU-1">Legacy item</a></li>
<li><a href="/api/safe-search?q=keyboard">Safe search</a></li>
<li><a href="/api/safe-redirect?next=/dashboard">Safe redirect</a></li>
<li><a href="/api/safe-fetch?url=https://example.com">Safe preview</a></li>
<li><a href="/api/legacy-session">Legacy session</a></li>
<li><a href="/legacy/checkout.php">Legacy checkout</a></li>
<li><a href="/legacy/orders.asp">Legacy orders</a></li>
<li><a href="/legacy/cart.aspx">Legacy cart</a></li>
<li><a href="/legacy/secure.aspx">Hardened cart</a></li>
</ul></body></html>"""

OPENAPI_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "OmniLab Shop API", "version": "1.0"},
    "paths": {
        "/api/cart": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"product_id": {"type": "integer"}, "quantity": {"type": "integer"}, "price": {"type": "number"}}}}}}}},
        "/api/checkout": {"post": {}},
        "/api/profile": {"patch": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"role": {"type": "string"}, "balance": {"type": "number"}}}}}}}},
        "/api/coupon": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"code": {"type": "string"}, "discount": {"type": "number"}}}}}}}},
    },
}


def render_lab_template(name: str) -> str:
    # VULNERABLE: evaluates {{a*b}} expressions in user input
    def repl(m):
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str({"*": a * b, "+": a + b, "-": a - b}[op])
    return re.sub(r"\{\{\s*(\d+)\s*([*+\-])\s*(\d+)\s*\}\}", repl, name)


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(payload: dict, alg: str = "HS256", secret: str = JWT_SECRET) -> str:
    header = _b64e(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = _b64e(json.dumps(payload).encode())
    if alg.lower() == "none":
        return f"{header}.{body}."
    sig = _b64e(hmac.new(secret.encode(), f"{header}.{body}".encode(), hashlib.sha256).digest())
    return f"{header}.{body}.{sig}"


def make_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    state = LabState()
    handler = type("_BoundLabHandler", (LabHandler,), {"state": state})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def run_lab(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = make_server(host, port)
    print(f"OmniLab vulnerable fixture listening on http://{host}:{server.server_address[1]} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run_lab()
