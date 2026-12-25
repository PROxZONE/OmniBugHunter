# Scope file and recipe file

Two JSON files control a test. The **scope file** says what you may test and how hard. The **recipe file** is optional and tells the scanner things it cannot guess, such as how to log in or which order belongs to whom.

## Scope file (`scope.json`)

```json
{
  "engagement": "example-bounty",
  "authorized": true,
  "authorization_note": "HackerOne program #123 scope, or the app I own",
  "targets": ["https://app.example.com"],
  "exclude": ["/api/account/delete"],
  "max_rps": 5,
  "max_requests": 1500,
  "timeout": 8,
  "allow_local": false,
  "identities": {
    "alice": { "headers": { "Cookie": "session=..." } },
    "bob":   { "headers": { "Cookie": "session=..." } }
  },
  "tokens": []
}
```

- `authorized` must be `true` and `authorization_note` non-empty, otherwise the engine refuses to run.
- `targets` supports exact origins, ports, base paths (`https://example.com/staging`) and wildcard subdomains (`https://*.example.com`, apex excluded).
- Every request (including redirects, SSRF canary probes and `http_probe` tool calls) passes `ScopeGuard.check`.
- `exclude` entries starting with `/` are path prefixes; others are substrings.
- `allow_local` is needed for `127.0.0.1` / private ranges (used by the lab and eval). Cloud metadata hosts are always blocked.
- `identities` are the two accounts used by IDOR / mass-assignment / race tests. Use disposable test accounts in the program's scope.

Check a URL without sending anything:

```bash
python3 -m ombh scope-check --scope scope.json --url https://app.example.com/api/cart
```

### All scope fields

| Field | Default | Meaning |
|---|---|---|
| `targets` | required | Full addresses you may test |
| `authorized`, `authorization_note` | `false`, empty | Your statement that you have permission, and which one |
| `exclude` | none | Paths or text that are never requested. Encoded spellings of the same path are blocked too |
| `ports` | none | Other ports of the same hosts: a list such as `[22, 8080, 8443]`, or `"common"` for a built-in list of server ports |
| `identities` | none | Two test accounts, each with `headers` and optionally `username`. Needed for the access-control checks |
| `tokens` | none | Session tokens (JWT) of your test accounts |
| `program` | none | The permission this test runs under. Required for government targets, see [GOVERNMENT.md](GOVERNMENT.md) |
| `window` | none | Agreed time: `not_before`, `not_after` (ISO 8601), `hours` such as `"22-06"`, `utc_offset_minutes`. Outside it, nothing is sent |
| `contact`, `headers` | none | Contact in the User-Agent, and headers added to every request, for example `{"X-Bug-Bounty": "my-handle"}` |
| `oob` | none | Your own callback listener for blind bugs: `host`, `http_port`, `dns_port`, `bind`, `public_ip` |
| `max_rps`, `max_requests`, `workers`, `timeout` | 5, 1500, 4, 10 | Requests per second, total requests, parallel requests, seconds per request |
| `allow_local` | `false` | Allow private networks and localhost |
| `proxy` | none | Send traffic through Burp or ZAP, for example `http://127.0.0.1:8080` |
| `verify_tls` | `true` | Set to `false` for a test system with a self-signed certificate |

A misspelled safety field, such as `exclued`, stops the scan instead of being ignored.

## Recipe file (`recipe.json`)

The recipe tells the engine which flows to exercise. See `recipe.example.json` and `evals/recipe.json`.

```json
{
  "business": {
    "flows": [{
      "name": "checkout-flow",
      "identity": "alice",
      "steps": [
        { "method": "POST", "url": "/api/cart", "json": { "product_id": 1, "quantity": 1, "price": 49.99 } },
        { "method": "POST", "url": "/api/checkout", "json": {} }
      ],
      "price_fields": ["price"],
      "quantity_fields": ["quantity"],
      "total_field": "total"
    }]
  },
  "idor": [{ "method": "GET", "url": "/api/orders/1001", "owner": "alice", "attacker": "bob" }],
  "authz": [{ "method": "GET", "url": "/api/admin", "identity": "bob", "label": "admin panel" }],
  "mass_assignment": [{ "method": "PATCH", "url": "/api/profile", "identity": "alice", "json": { "name": "Alice" } }],
  "login": {
    "url": "/api/login",
    "json": { "username": "alice", "password": "password123" },
    "valid_username": "alice", "invalid_username": "no-such-user", "wrong_password": "wrong-password"
  },
  "session": {
    "login": { "url": "/api/login", "json": { "username": "alice", "password": "password123" } },
    "protected": { "url": "/api/profile", "identity": "alice" }
  },
  "race": [{ "name": "redeem", "url": "/api/redeem", "identity": "alice", "json": { "code": "GIFT-100" }, "concurrency": 8, "max_success": 1, "success_field": "credited" }],
  "rate_limit": [{ "method": "GET", "url": "/api/products/1", "requests": 15 }],
  "graphql": ["/api/graphql"],
  "jwt": { "protected_url": "/api/jwt/me", "tokens": ["<jwt>"] }
}
```

How a business-logic flow is judged: the baseline flow must be accepted and produce a `total_field` (e.g. `49.99`). Each variant re-runs the same steps with one field changed; a finding is raised only when the server accepts the tampered flow **and** the resulting total drops by ≥10%, is ≤ 0, or an unbounded quantity scales the total by ≥1000×. A server that ignores client prices (like the lab's `/api/quote`) produces no finding.

### All recipe sections

The sections above still work the same way. These were added:

| Section | Example | Used by |
|---|---|---|
| `seeds` | `["/portal", "/api"]` | Extra pages to start the crawl from |
| `endpoints` | `[{"url": "/api/search", "method": "POST", "json": {"q": "a"}}]` | Requests that links and forms do not show. Also: `params` (query or form values), `headers`, `cookies`, `path_params`, `identity` |
| `upload` | `[{"url": "/upload", "field": "file"}]` | `file_upload` (needs `--intrusive`) |
| `password_reset` | `{"url": "/forgot", "form": {"email": "my-test-account@example.org"}}` | `reset_poisoning` (needs `--intrusive`). Use your own test account |
| `llm` | `[{"url": "/assistant", "field": "message", "page": "/chat"}]` | `llm_injection`, `llm_output`. `page` (optional) shows earlier answers |
| `rag` | `[{"store": {"url": "/kb/add", "field": "text"}, "ask": {"url": "/kb/ask", "field": "question"}}]` | `rag_injection`: an address that adds a document, and one that asks about documents. Optional `cleanup` |
| `oauth` | `["/oauth/authorize?client_id=..."]` | `oauth`: login addresses that no page links to |
| `saml` | `[{"url": "/saml/acs", "response": "<base64>", "other_user": "bob", "check": "/account"}]` | `saml`: a login message of your own test account, and a second test user |
| `mfa` | `[{"url": "/mfa", "field": "code", "identity": "half", "protected": "/account", "marker": "Balance"}]` | `mfa`: `identity` has only passed the password step. At most 10 wrong codes are sent |
| `workflow` | `[{"name": "order", "identity": "alice", "once": true, "reset": [...], "steps": [{"url": "/cart", "json": {}}, {"name": "payment", "url": "/pay", "json": {}, "required": true}, {"url": "/finish", "json": {}}]}]` | `workflow`: skips `required` steps, repeats the last request when `once` is true, and uses a step with `"discount": true` twice |
| `internal` | `true` | `dns_rebinding`: this public address shows an internal site |
| `code_seeds`, `code_endpoints` | written by `ombh code --recipe-out` | Addresses that were found in the source code |
| `websocket` | `["/ws"]` | `websocket_origin` |
| `xxe` | `{"endpoints": ["/api/import"]}` | `xxe` |
| `path_traversal_params` | `["doc"]` | Extra parameter names for `path_traversal` |
| `targets` | `{"https://b.example.com": {"login": {...}}}` | Own settings for one of several targets |
