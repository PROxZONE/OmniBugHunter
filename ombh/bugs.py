"""The catalogue of named bugs and bug classes, with what finds each of them and how sure that is.

``ombh bugs`` shows it. It says openly what this program cannot test, such as flaws in radio chips.
"""

from __future__ import annotations

import csv
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator

from .intel import exploited, load

COLUMNS = ("Bug_ID", "Bug_Name", "Standard_Ref", "Category", "Target_Domain", "Severity", "CWE", "Found_By", "How_Sure", "Note")
_PREFIX = {
    "Web Application": "WebApp", "REST / GraphQL API": "REST", "Authentication & IAM": "AuthIAM", "Payment & Billing Engine": "PaymentCore", "Cloud & Kubernetes": "CloudK8s", "Linux Kernel & OS": "LinuxKernel",
    "Browser & JS Engine": "BrowserEngine", "Android / iOS Mobile": "MobileApp", "CI/CD & Supply Chain": "CICD", "LLM & AI Pipeline": "AIEngine", "Database & Storage": "DatabaseStorage", "Network & TLS Stack": "NetworkTLS",
}


@lru_cache(maxsize=1)
def catalogue() -> dict[str, Any]:
    return load("bugs")


def entries() -> list[dict[str, Any]]:
    """Named bugs first, then the classes. ``kind`` tells them apart."""
    data = catalogue()
    return [{"kind": "named", "id": b["name"], **b} for b in data["named"]] + [{"kind": "class", "cve": [], **b} for b in data["classes"]]


def commands(entry: dict[str, Any]) -> list[str]:
    """The commands to type for this bug."""
    out = []
    scans = [f[5:] for f in entry["found_by"] if f.startswith("scan:")]
    rules = [f[5:] for f in entry["found_by"] if f.startswith("code:")]
    if scans:
        out.append(f"ombh scan --recipe recipe.json --active --checks {','.join(scans)}")
    if "host" in entry["found_by"]:
        out.append("ombh host")
    if rules:
        out.append("ombh code PATH")
    return out


def search(words: str = "", *, kind: str = "", category: str = "", sure: str = "") -> list[dict[str, Any]]:
    needle = words.lower().split()
    out = []
    for entry in entries():
        text = " ".join((entry["id"], entry["name"], entry["category"], entry["cwe"], *entry["cve"], *entry["found_by"], entry["note"])).lower()
        if all(w in text for w in needle) and kind in ("", entry["kind"]) and category.lower() in entry["category"].lower() and sure in ("", entry["sure"]):
            out.append(entry)
    return out


def coverage() -> dict[str, dict[str, int]]:
    """How many named bugs and classes are found, and how sure."""
    out: dict[str, dict[str, int]] = {}
    for entry in entries():
        row = out.setdefault(entry["kind"], dict.fromkeys(catalogue()["sure"], 0))
        row[entry["sure"]] += 1
    return out


def matrix() -> Iterator[dict[str, str]]:
    """Every named bug, and every class in every kind of system: a list to plan tests with."""
    number = 0
    data = catalogue()
    for entry in entries():
        for domain in ["Cross-Platform / Famous CVE"] if entry["kind"] == "named" else data["domains"]:
            number += 1
            named = entry["kind"] == "named"
            known = next((k for k in map(exploited, entry["cve"]) if k), None)
            yield dict(zip(COLUMNS, (
                f"BUG-{number:04}", entry["name"] if named else f"{_PREFIX[domain]}_{entry['id']}", " ".join(entry["cve"]) if named else entry["name"], entry["category"], domain, entry["severity"].upper(), entry["cwe"],
                " ".join(entry["found_by"]) or "-", entry["sure"], " ".join(t for t in (entry["note"], "Used in real attacks (CISA KEV)." if known else "") if t),
            )))


def write_csv(path: str | Path) -> int:
    rows = list(matrix())
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def compare_csv(path: str | Path) -> dict[str, Any]:
    """Look up every row of a bug list (CSV with a name column) in the catalogue."""
    named = {}
    for entry in entries():
        for key in (entry["name"], entry["id"], *entry["cve"]):
            named.setdefault(_plain(key), entry)
    found: dict[str, int] = dict.fromkeys(catalogue()["sure"], 0)
    unknown = []
    with open(path, newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        names = [str(v) for k, v in row.items() if k and v and any(w in k.lower() for w in ("name", "ref", "cve"))]
        keys = [_plain(k) for name in names for k in (name, name.partition("_")[2]) if k]
        entry = next((named[k] for k in keys if k in named), None)
        if entry:
            found[entry["sure"]] += 1
        else:
            unknown.append(" / ".join(names))
    return {"rows": len(rows), "found": found, "unknown": unknown}


def _plain(text: str) -> str:
    return "".join(c for c in text.lower() if c.isalnum())
