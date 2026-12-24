"""Vulnerability intelligence: known exploited CVEs, vulnerable libraries and server versions.

The bundled copies work offline. ``ombh intel update`` fetches fresh copies from the official sources
into ``~/.ombh/intel`` (or ``$OMBH_DATA/intel``), and those are used first.
"""

from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

BUNDLED = Path(__file__).parent
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
RETIRE_URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json"


def data_dir() -> Path:
    return Path(os.environ.get("OMBH_DATA") or Path.home() / ".ombh")


@lru_cache(maxsize=8)
def _read(path: str, _modified: float) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load(name: str) -> dict[str, Any]:
    """The newest usable copy of ``name`` (kev, retirejs or servers)."""
    for folder in (data_dir() / "intel", BUNDLED):
        path = folder / f"{name}.json"
        try:
            return _read(str(path), path.stat().st_mtime)
        except (OSError, ValueError):
            continue
    return {}


# --- known exploited vulnerabilities ---------------------------------------------


def compact_kev(raw: dict[str, Any]) -> dict[str, Any]:
    rows = [
        [
            v["cveID"], v["vendorProject"].strip(), v["product"].strip(), v["vulnerabilityName"].strip(), v["dateAdded"], v["dueDate"],
            v.get("knownRansomwareCampaignUse") == "Known", ",".join(v.get("cwes") or []),
        ]
        for v in raw["vulnerabilities"]
    ]
    return {"source": KEV_URL, "license": "CC0-1.0", "version": raw["catalogVersion"], "fields": ["cve", "vendor", "product", "name", "added", "due", "ransomware", "cwe"], "rows": rows}


def compact_retire(raw: dict[str, Any], version: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, item in raw.items():
        if name == "retire-example" or not item.get("vulnerabilities"):
            continue
        extractors = {k: v for k, v in (item.get("extractors") or {}).items() if k in ("filename", "uri", "filecontent")}
        problems = []
        for v in item["vulnerabilities"]:
            ids = {k: x for k, x in (v.get("identifiers") or {}).items() if k in ("summary", "CVE", "githubID")}
            problems.append({**{k: v[k] for k in ("atOrAbove", "below", "severity") if k in v}, "identifiers": ids})
        if extractors:
            out[name] = {"extractors": extractors, "vulnerabilities": problems}
    return {"source": RETIRE_URL, "license": "Apache-2.0", "version": version, "libraries": out}


@lru_cache(maxsize=2)
def _kev_index(version: str) -> dict[str, list]:
    return {row[0].lower(): row for row in load("kev").get("rows", [])}


def exploited(cve: str) -> dict[str, Any] | None:
    """The CISA KEV entry of a CVE that is known to be used in real attacks."""
    kev = load("kev")
    row = _kev_index(kev.get("version", "")).get(cve.lower())
    return dict(zip(kev["fields"], row)) if row else None


def search_kev(text: str = "", vendor: str = "", product: str = "", limit: int = 0) -> list[dict[str, Any]]:
    kev = load("kev")
    needle = text.strip().lower()
    out = []
    for row in kev.get("rows", []):
        if vendor and row[1].lower() != vendor.lower():
            continue
        if product and product.lower() not in row[2].lower():
            continue
        if needle and not all(word in " ".join(str(c) for c in row[:5]).lower() for word in needle.split()):
            continue
        out.append(dict(zip(kev["fields"], row)))
        if limit and len(out) >= limit:
            break
    return out


# --- update ----------------------------------------------------------------------------


def _download(url: str) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": "omnibughunter-intel"})
    with urllib.request.urlopen(request, timeout=60) as resp:
        return json.loads(resp.read())


def update(folder: Path | None = None, download: Callable[[str], Any] = _download) -> dict[str, str]:
    """Fetch new data. A file is only replaced when the download is complete and looks right."""
    folder = folder or data_dir() / "intel"
    folder.mkdir(parents=True, exist_ok=True)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    fresh = {"kev": compact_kev(download(KEV_URL)), "retirejs": compact_retire(download(RETIRE_URL), today)}
    if len(fresh["kev"]["rows"]) < 1000 or len(fresh["retirejs"]["libraries"]) < 40:
        raise ValueError("the downloaded data looks incomplete; the old copy was kept")
    for name, data in fresh.items():
        temporary = folder / f"{name}.json.tmp"
        temporary.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
        temporary.replace(folder / f"{name}.json")
    return {name: data["version"] for name, data in fresh.items()}


def status() -> dict[str, Any]:
    kev, retire, servers = load("kev"), load("retirejs"), load("servers")
    return {
        "kev": {"version": kev.get("version", ""), "entries": len(kev.get("rows", [])), "source": KEV_URL},
        "retirejs": {"version": retire.get("version", ""), "entries": len(retire.get("libraries", {})), "source": RETIRE_URL},
        "servers": {"version": servers.get("version", ""), "entries": len(servers.get("products", {})), "source": "bundled"},
    }
