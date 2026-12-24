"""Score an OmniBugHunter checkout against OWASP Benchmark for Python (published ground truth)."""

import argparse
import collections
import csv
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

CLASS_MAP = {
    "cmdi": {"injection.command", "injection.command_oob"},
    "codeinj": {"injection.code"},
    "deserialization": {"deserialization.untrusted", "deserialization.confirmed"},
    "ldapi": {"injection.ldap"},
    "pathtraver": {"injection.path_traversal"},
    "redirect": {"redirect.open"},
    "securecookie": {"misconfig.cookie_flags"},
    "sqli": {"injection.sql"},
    "xpathi": {"injection.xpath"},
    "xss": {"injection.reflected_xss", "injection.stored_xss"},
    "xxe": {"injection.xxe"},
}
NOT_BLACK_BOX = ("hash", "weakrand", "trustbound")


def load_cases(base):
    exp = {}
    with open(f"{base}/expectedresults-0.1.csv") as fh:
        for row in csv.reader(fh):
            if row and row[0].startswith("BenchmarkTest"):
                exp[row[0]] = (row[1], row[2] == "true")
    cases = []
    for t in ET.parse(f"{base}/data/benchmark-crawler-http.xml").getroot():
        name = t.get("tcName")
        cat, real = exp[name]
        path = "/" + t.get("URL").split("/", 3)[3]
        by = collections.defaultdict(dict)
        for c in t:
            by[c.tag][c.get("name")] = c.get("value")
        own = [c for c in t if c.get("name") == name or c.get("value") == name or c.get("name") == "Referer"]
        style = own[0].tag + ("-name" if own and own[0].get("value") == name else "")
        ep = {
            "url": path,
            "method": "GET" if by["getparam"] else "POST",
            "params": dict(by["getparam"] or by["formparam"]),
            "headers": dict(by["header"]),
            "cookies": dict(by["cookie"]),
        }
        cases.append({"name": name, "cat": cat, "real": real, "style": style, "endpoint": ep})
    return cases


SCAN = r"""
import json, sys, time
cfg = json.load(open(sys.argv[1]))
sys.path.insert(0, cfg["engine"])
from ombh.scope import ScopePolicy
from ombh.scanner import engine as _engine
from ombh.scanner.base import DiscoveryResult
from ombh.scanner.engine import run_scan
_engine.discover = lambda *a, **k: DiscoveryResult()   # inputs come from the benchmark's own crawler file
policy = ScopePolicy(engagement="owasp-benchmark", targets=[cfg["base"]], authorized=True, authorization_note="local benchmark",
                     allow_local=True, max_rps=1e6, max_requests=10**8, timeout=15)
t = time.monotonic()
kw = dict(cfg.get("scan_kwargs") or {})
res = run_scan(policy, recipe=cfg["recipe"], active=True, check_names=cfg["checks"], **kw)
json.dump({"findings": [f.to_dict() for f in res.findings], "requests": res.stats.requests_made, "secs": time.monotonic() - t,
           "errors": res.stats.errors, "per_check": res.stats.per_check}, open(cfg["out"], "w"))
"""


def wait_port(port, proc, limit=60):
    end = time.time() + limit
    while time.time() < end:
        if proc.poll() is not None:
            raise SystemExit(f"target on port {port} exited early with {proc.returncode}")
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return
        except OSError:
            time.sleep(0.2)
    raise SystemExit("target did not start")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", required=True)
    ap.add_argument("--python", required=True)
    ap.add_argument("--engine", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--work", default=".")
    ap.add_argument("--shards", type=int, default=3)
    ap.add_argument("--categories", default="")
    ap.add_argument("--checks", default="")
    ap.add_argument("--limit", type=int, default=0, help="only the first N cases per category")
    ap.add_argument("--style", default="", help="only cases whose input style contains this text, for example: name")
    ap.add_argument("--http", dest="https", action="store_false", help="plain HTTP: faster, but the Secure cookie flag cannot be judged")
    ap.add_argument("--recipe-extra", default="{}")
    ap.add_argument("--scan-kwargs", default="{}")
    a = ap.parse_args()
    cats = set(filter(None, a.categories.split(","))) or set(CLASS_MAP)
    cases = [c for c in load_cases(a.benchmark) if c["cat"] in cats and a.style in c["style"]]
    if a.limit:
        seen = collections.Counter()
        keep = []
        for c in cases:
            k = (c["cat"], c["real"])
            seen[k] += 1
            if seen[k] <= a.limit:
                keep.append(c)
        cases = keep
    procs, scans, t0 = [], [], time.time()
    tls, env, scheme = [], dict(os.environ), "http"
    if a.https:
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                f"{a.work}/key.pem",
                "-out",
                f"{a.work}/cert.pem",
            ],
            check=True,
            capture_output=True,
        )
        tls, env, scheme = ["--cert", f"{a.work}/cert.pem", "--key", f"{a.work}/key.pem"], {**env, "SSL_CERT_FILE": f"{a.work}/cert.pem"}, "https"
    try:
        for i in range(a.shards):
            d = f"{a.work}/shard{i}"
            shutil.copytree(a.benchmark, d)
            port = 21000 + i
            log = open(f"{a.work}/server{i}.log", "w")
            p = subprocess.Popen(
                [a.python, "-m", "flask", "--app", "app.py", "run", "--debug", "--no-reload", "--host", "127.0.0.1", "--port", str(port), *tls],
                cwd=d,
                stdout=log,
                stderr=log,
            )
            procs.append(p)
        for i, p in enumerate(procs):
            wait_port(21000 + i, p)
        ready = time.time() - t0
        for i in range(a.shards):
            mine = cases[i :: a.shards]
            recipe = {"endpoints": [c["endpoint"] for c in mine], **json.loads(a.recipe_extra)}
            xxe = [c["endpoint"]["url"] for c in mine if c["cat"] == "xxe"]
            if xxe:
                recipe["xxe"] = {"endpoints": xxe}
            cfg = {
                "engine": a.engine,
                "base": f"{scheme}://127.0.0.1:{21000 + i}/",
                "recipe": recipe,
                "scan_kwargs": json.loads(a.scan_kwargs),
                "checks": [x for x in a.checks.split(",") if x] or None,
                "out": f"{a.work}/scan{i}.json",
            }
            json.dump(cfg, open(f"{a.work}/cfg{i}.json", "w"))
            scans.append(subprocess.Popen([sys.executable, "-c", SCAN, f"{a.work}/cfg{i}.json"], env=env))
        rcs = [s.wait() for s in scans]
        if any(rcs):
            raise SystemExit(f"scan failed: {rcs}")
    finally:
        for p in procs:
            p.terminate()
    shards = [json.load(open(f"{a.work}/scan{i}.json")) for i in range(a.shards)]
    findings = [f for s in shards for f in s["findings"]]
    by_case = collections.defaultdict(set)
    for f in findings:
        m = re.search(r"(BenchmarkTest\d{5})", f["url"])
        # like the official scorecard (CWE-614): only a missing Secure flag counts, other cookie advice does not
        if f["bug_class"] == "misconfig.cookie_flags" and f.get("cwe") != "CWE-614":
            continue
        if m:
            by_case[m.group(1)].add(f["bug_class"])
        # a clustered finding lists its other URLs as duplicates
        for u in f.get("affected_urls") or []:
            m = re.search(r"(BenchmarkTest\d{5})", u)
            if m:
                by_case[m.group(1)].add(f["bug_class"])
    rows, detail, styles = {}, [], collections.defaultdict(lambda: [0, 0])
    for c in cases:
        hit = bool(by_case[c["name"]] & CLASS_MAP[c["cat"]])
        r = rows.setdefault(c["cat"], {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
        r[("tp" if hit else "fn") if c["real"] else ("fp" if hit else "tn")] += 1
        if c["real"]:
            styles[c["style"]][0] += hit
            styles[c["style"]][1] += 1
        detail.append({**{k: c[k] for k in ("name", "cat", "real", "style")}, "hit": hit, "classes": sorted(by_case[c["name"]])})
    print(f"{'category':16}{'real':>5}{'found':>6}{'TPR':>7}{'safe':>6}{'false+':>7}{'FPR':>7}{'score':>7}")
    tot = collections.Counter()
    scores = []
    for cat, r in sorted(rows.items()):
        P, N = r["tp"] + r["fn"], r["fp"] + r["tn"]
        tpr, fpr = r["tp"] / P if P else 0, r["fp"] / N if N else 0
        scores.append(tpr - fpr)
        tot.update(r)
        print(f"{cat:16}{P:5}{r['tp']:6}{tpr:7.0%}{N:6}{r['fp']:7}{fpr:7.0%}{tpr - fpr:7.0%}")
    P, N = tot["tp"] + tot["fn"], tot["fp"] + tot["tn"]
    print(
        f"{'ALL':16}{P:5}{tot['tp']:6}{tot['tp'] / P:7.0%}{N:6}{tot['fp']:7}{tot['fp'] / max(N, 1):7.0%}{sum(scores) / len(scores):7.0%}  (score = mean of category scores)"
    )
    print("found by input style:", {k: f"{v[0]}/{v[1]}" for k, v in sorted(styles.items())})
    off = collections.Counter(cl for d in detail for cl in d["classes"] if cl not in CLASS_MAP[d["cat"]])
    print("other classes reported on these cases:", dict(off.most_common(12)))
    reqs = sum(s["requests"] for s in shards)
    print(
        f"requests={reqs} startup={ready:.0f}s scan={max(s['secs'] for s in shards):.0f}s errors={sum(len(s['errors']) for s in shards)}",
        [e for s in shards for e in s["errors"]][:3],
    )
    json.dump({"rows": rows, "detail": detail, "requests": reqs, "per_check": [s["per_check"] for s in shards], "findings": findings}, open(a.out, "w"))


if __name__ == "__main__":
    main()
