"""Score an OmniBugHunter checkout against DSVW (crawled web app) and VAmPI (REST API with two users)."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from owasp_benchmark import wait_port

# (what is vulnerable, bug classes that count, text the finding's url/parameter must contain)
DSVW = [
    ("SQL injection in id", {"injection.sql"}, "id"),
    ("SQL injection in login password", {"injection.sql"}, "password"),
    ("Reflected XSS in v", {"injection.reflected_xss"}, "v"),
    ("Stored XSS in comment", {"injection.stored_xss"}, "comment"),
    ("DOM XSS via location.hash", {"injection.dom_xss"}, ""),
    ("JSONP callback injection", {"injection.jsonp", "injection.reflected_xss"}, "callback"),
    ("XXE in xml", {"injection.xxe"}, "xml"),
    ("SSRF in path", {"ssrf.server_side_request"}, "path"),
    ("Path traversal in path", {"injection.path_traversal"}, "path"),
    ("XPath injection in name", {"injection.xpath"}, "name"),
    ("Open redirect in redir", {"redirect.open"}, "redir"),
    ("Command injection in domain", {"injection.command"}, "domain"),
    ("Remote file inclusion in include", {"injection.file_inclusion", "injection.path_traversal", "ssrf.server_side_request", "injection.code"}, "include"),
    ("Header injection in charset", {"injection.crlf"}, "charset"),
    ("Unsafe deserialization in object", {"deserialization.untrusted", "deserialization.confirmed"}, "object"),
    ("Template injection in tmpl", {"injection.ssti", "injection.format_string"}, "tmpl"),
    ("Parameter pollution on login", {"injection.http_parameter_pollution"}, "password"),
    ("Error page leaks paths and code", {"exposure.stack_trace"}, ""),
    ("Clickjacking (no frame protection)", {"misconfig.missing_header", "misconfig.clickjacking"}, "frame"),
]
VAMPI = [
    ("SQL injection in /users/v1/{username}", {"injection.sql"}, "/users/v1/"),
    ("Any user can change another user's password", {"access_control.bola_write", "access_control.idor", "access_control.bfla"}, "password"),
    ("Any user can read another user's book (BOLA)", {"access_control.idor", "access_control.bola"}, "/books/v1/"),
    ("Mass assignment: register as admin", {"access_control.mass_assignment"}, "register"),
    ("Debug endpoint returns all passwords", {"exposure.sensitive_data", "exposure.credentials", "api.excessive_data"}, "_debug"),
    ("User enumeration on login", {"auth.user_enumeration"}, "login"),
    ("No rate limit on login", {"auth.missing_rate_limit"}, "login"),
    ("JWT signed with a guessable key", {"auth.jwt_weak_secret"}, ""),
]
SCAN = r"""
import json, sys, time
cfg = json.load(open(sys.argv[1])); sys.path.insert(0, cfg["engine"])
from ombh.scope import ScopePolicy
from ombh.scanner.engine import run_scan
known = set(ScopePolicy.__dataclass_fields__)
policy = ScopePolicy(**{k: v for k, v in cfg["scope"].items() if k in known})
t = time.monotonic()
import inspect
extra = {"intrusive": True} if "intrusive" in inspect.signature(run_scan).parameters else {}  # local practice app: everything allowed
res = run_scan(policy, recipe=cfg["recipe"], active=True, **extra, log=lambda m: print(m, file=sys.stderr))
json.dump({"findings": [f.to_dict() for f in res.findings], "requests": res.stats.requests_made, "secs": time.monotonic() - t,
           "errors": res.stats.errors, "per_check": res.stats.per_check}, open(cfg["out"], "w"))
"""


def http(method, url, body=None, headers=None):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode() if body is not None else None, method=method, headers={"Content-Type": "application/json", **(headers or {})}
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read().decode()


def main():
    ap = argparse.ArgumentParser()
    for x in ("app", "target", "python", "engine", "out"):
        ap.add_argument("--" + x, required=True)
    ap.add_argument("--work", default=".")
    a = ap.parse_args()
    d = f"{a.work}/app"
    shutil.copytree(a.target, d)
    log = open(f"{a.work}/server.log", "w")
    port = 22000
    scope = {
        "engagement": a.app,
        "targets": [f"http://127.0.0.1:{port}/"],
        "authorized": True,
        "authorization_note": "local practice app",
        "allow_local": True,
        "max_rps": 1e6,
        "max_requests": 10**7,
        "timeout": 10,
    }
    if a.app == "dsvw":
        p = subprocess.Popen([a.python, "dsvw.py", "--host=127.0.0.1", f"--port={port}"], cwd=d, stdout=log, stderr=log)
        truth, recipe = DSVW, {}
    else:
        p = subprocess.Popen(
            [a.python, "app.py"], cwd=d, stdout=log, stderr=log, env={**os.environ, "port": str(port), "vulnerable": "1", "tokentimetolive": "7200"}
        )
        truth, recipe = (
            VAMPI,
            {
                "login": {"url": "/users/v1/login", "json": {"username": "name1", "password": "pass1"}, "valid_username": "name1"},
                "rate_limit": [{"url": "/users/v1/login", "method": "POST", "json": {"username": "name1", "password": "x"}, "requests": 15}],
                "jwt": {"protected_url": "/me"},
            },
        )
    try:
        wait_port(port, p)
        base = f"http://127.0.0.1:{port}"
        if a.app == "vampi":
            time.sleep(1)
            http("GET", base + "/createdb")
            ids = {}
            for u, pw in (("name1", "pass1"), ("name2", "pass2")):
                ids[u] = json.loads(http("POST", base + "/users/v1/login", {"username": u, "password": pw}))["auth_token"]
            scope["identities"] = {u: {"headers": {"Authorization": f"Bearer {t}"}, "username": u} for u, t in ids.items()}
            scope["tokens"] = [ids["name1"]]
        json.dump({"engine": a.engine, "scope": scope, "recipe": recipe, "out": f"{a.work}/scan.json"}, open(f"{a.work}/cfg.json", "w"))
        if subprocess.call([sys.executable, "-c", SCAN, f"{a.work}/cfg.json"], stderr=open("/mnt/out/scan.log", "w") if os.path.isdir("/mnt/out") else None):
            raise SystemExit("scan failed")
    finally:
        p.terminate()
    r = json.load(open(f"{a.work}/scan.json"))
    found = 0
    for label, classes, needle in truth:
        hits = [f for f in r["findings"] if f["bug_class"] in classes and (needle in f["url"] or needle in (f.get("parameter") or "") or not needle)]
        found += bool(hits)
        print(f"  {'FOUND ' if hits else 'missed'}  {label}")
    print(f"{a.app}: {found}/{len(truth)} known flaws, {len(r['findings'])} findings, {r['requests']} requests, {r['secs']:.0f}s, errors={r['errors'][:3]}")
    json.dump(r, open(a.out, "w"))


if __name__ == "__main__":
    main()
