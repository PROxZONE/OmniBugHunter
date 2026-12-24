"""Signature engine: finds known products, admin consoles, open services and leaked files.

Signatures are JSON rows in ``data/signatures``. Your own rows, or templates imported with
``ombh templates import``, are read from ``~/.ombh/templates`` and run by the ``templates`` check.

A row matches when the status fits, every ``body`` and ``headers`` pattern is found, at least one of
``any`` / ``headers_any`` is found (when given), and no ``not`` pattern is found.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import intel
from ..http import Response
from ..models import Finding
from .analysis import not_found, token
from .base import Check, ScanContext, register
from .scan_utils import in_scope

FOLDER = Path(__file__).with_name("data") / "signatures"

# class -> (impact, fix, CWE)
ADVICE = {
    "exposure.admin_console": (
        "Attackers can try stolen passwords and known bugs of this product directly against its administration page.",
        "Allow the administration page only from a management network or VPN, turn on multi-factor login and keep the product updated.",
        "CWE-749",
    ),
    "exposure.unauthenticated_service": (
        "Anyone who can reach the address can read data or control the service without a password.",
        "Turn on authentication, bind the service to an internal address and block the port at the firewall. Check logs for past access.",
        "CWE-306",
    ),
    "exposure.sensitive_file": (
        "The file can hold source code, passwords or personal data that open the way into other systems.",
        "Remove the file from the web folder, block such names on the web server, and change every secret that was inside.",
        "CWE-538",
    ),
    "exposure.framework_debug": (
        "Internal details such as addresses, settings and running requests help an attacker plan the next step.",
        "Switch the page off in production or allow it only from localhost.",
        "CWE-215",
    ),
    "component.known_vulnerability": (
        "Public attack code exists for this problem.",
        "Install the vendor's update now, then look for signs of earlier attacks.",
        "CWE-1395",
    ),
    "deserialization.exposed_endpoint": (
        "Java or .NET objects sent to this address can run code on the server when the product is not patched.",
        "Remove or block the address and install the vendor's update.",
        "CWE-502",
    ),
    "misconfig.default_page": ("A leftover default page shows that the server was not finished or hardened.", "Remove default pages, examples and documentation.", "CWE-1188"),
    "misconfig.installer": ("Whoever opens the setup page first can take over the application.", "Finish or remove the installer.", "CWE-1188"),
    "exposure.directory_listing": ("Visitors can browse files that were never meant to be linked.", "Turn off automatic folder listings.", "CWE-548"),
    "exposure.api_docs": ("The full list of calls makes it easier to find weak ones.", "Publish API documentation on purpose only; otherwise ask for a login.", "CWE-200"),
}
_DEFAULT_ADVICE = ("Gives an attacker useful information about the system.", "Hide or restrict it if it is not needed.", "CWE-200")
# On sites that answer every address with the same page, only a product name is still meaningful.
_PRODUCT_CLASSES = ("exposure.admin_console", "technology.detected", "misconfig.default_page")


@lru_cache(maxsize=1)
def bundled() -> tuple[dict[str, Any], ...]:
    rows: list[dict[str, Any]] = []
    for path in sorted(FOLDER.glob("*.json")):
        pack = json.loads(path.read_text(encoding="utf-8"))
        rows += [{**row, "pack": pack["pack"]} for row in pack["signatures"]]
    return tuple(rows)


def user_templates(folder: Path | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted((folder or intel.data_dir() / "templates").glob("*.json")):
        pack = json.loads(path.read_text(encoding="utf-8"))
        rows += [{**row, "pack": pack.get("pack", path.stem)} for row in pack.get("signatures", [])]
    return rows


@lru_cache(maxsize=4096)
def _rx(pattern: str) -> re.Pattern[str]:
    # DOTALL: bodies are searched as one text, so a pattern may span lines.
    return re.compile(pattern, re.S)


def _header_text(resp: Response) -> str:
    return "\n".join(f"{k}: {v}" for k, v in resp.headers.items())


def _part(resp: Response, name: str) -> str:
    if name == "header":
        return _header_text(resp)
    return resp.body if name == "body" else _header_text(resp) + "\n\n" + resp.body


def _matcher_hit(resp: Response, matcher: dict[str, Any]) -> bool:
    """One matcher of an imported template."""
    values = matcher.get("values") or []
    if matcher["type"] == "status":
        hit = resp.status in values
    else:
        text = _part(resp, matcher.get("part", "body"))
        if matcher["type"] == "regex":
            hits = (_rx(v).search(text) is not None for v in values)
        else:
            text = text.lower() if matcher.get("ci") else text
            hits = ((v.lower() if matcher.get("ci") else v) in text for v in values)
        hit = all(hits) if matcher.get("condition") == "and" else any(hits)
    return hit != bool(matcher.get("negative"))


def matches(resp: Response, row: dict[str, Any]) -> bool:
    if resp.status == 0:
        return False
    if row.get("matchers"):
        hits = (_matcher_hit(resp, m) for m in row["matchers"])
        return all(hits) if row.get("condition") == "and" else any(hits)
    if resp.status not in row.get("status", [200]):
        return False
    headers = _header_text(resp)
    if not all(_rx(p).search(resp.body) for p in row.get("body", [])) or not all(_rx(p).search(headers) for p in row.get("headers", [])):
        return False
    if row.get("any") or row.get("headers_any"):
        if not any(_rx(p).search(resp.body) for p in row.get("any", [])) and not any(_rx(p).search(headers) for p in row.get("headers_any", [])):
            return False
    return not any(_rx(p).search(resp.body) for p in row.get("not", []))


def mask(text: str) -> str:
    """Show that a secret file was reached without copying the secrets into the report."""
    lines = []
    for line in text.splitlines()[:12]:
        shown = re.sub(r"([:=]\s*[\"']?)([^\s\"',;]{1,2})[^\"',;]*", r"\1\2***", line[:160])
        lines.append(shown if shown != line[:160] else line[:24] + ("…" if len(line) > 24 else ""))
    return "\n".join(lines) + "\n[values hidden by OmniBugHunter]"


def origins(ctx: ScanContext) -> list[str]:
    """The target itself plus the web servers found on its other allowed ports."""
    return list(dict.fromkeys([ctx.client.origin(ctx.base_url), *ctx.extra.get("web_services", [])]))


class _SignatureRunner(Check):
    source = "signature"

    def rows(self, ctx: ScanContext) -> list[dict[str, Any]]:
        raise NotImplementedError

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings = []
        for origin in origins(ctx):
            jobs: dict[tuple, list[tuple[dict[str, Any], int]]] = {}
            for row in self.rows(ctx):
                if row.get("risk") == "active" and not ctx.active:
                    continue
                paths = row["paths"][:3] if ctx.quick else row["paths"]
                for rank, path in enumerate(paths):
                    jobs.setdefault((row.get("method", "GET"), path, json.dumps(row.get("req_headers") or {}), row.get("data", "")), []).append((row, rank))
            results = ctx.map(lambda job, o=origin: self._fetch(ctx, o, *job), jobs.items())
            found: dict[str, tuple[int, dict[str, Any], Response]] = {}
            for hits in results:
                for row, rank, resp in hits:
                    if row["id"] not in found or rank < found[row["id"]][0]:
                        found[row["id"]] = (rank, row, resp)
            findings += [self._finding(ctx, row, resp) for _, row, resp in found.values()]
        return findings

    def _fetch(self, ctx: ScanContext, origin: str, request: tuple, wanted: list[tuple[dict[str, Any], int]]) -> list[tuple[dict[str, Any], int, Response]]:
        method, path, headers, data = request
        url = origin + path.replace("{{random}}", token("r"))
        if not in_scope(ctx, url):
            return []
        resp = ctx.client.request(method, url, headers=json.loads(headers), raw_body=data or None)
        hits = [(row, rank, resp) for row, rank in wanted if matches(resp, row)]
        if not hits:
            return []
        if path != "/" and resp.status == 200 and method == "GET" and not json.loads(headers) and not_found(ctx).is_missing(resp):
            hits = [h for h in hits if h[0]["class"] in _PRODUCT_CLASSES]
        for row, _, _ in hits:
            if row.get("product"):
                self._remember_version(ctx, row, resp)
        return hits

    @staticmethod
    def _remember_version(ctx: ScanContext, row: dict[str, Any], resp: Response) -> None:
        text = resp.header(row["version_header"]) if row.get("version_header") else resp.body
        match = _rx(row.get("version") or (r"([\d.]+\d)" if row.get("version_header") else r"(?!x)x()")).search(text)
        version = match.group(1).strip(".") if match and match.group(1) else ""
        with ctx.lock:
            if version or row["product"] not in ctx.discovery.technologies:
                ctx.discovery.technologies[row["product"]] = version
                ctx.extra.setdefault("product_urls", {})[row["product"]] = resp.url

    def _finding(self, ctx: ScanContext, row: dict[str, Any], resp: Response) -> Finding:
        impact, fix, cwe = ADVICE.get(row["class"], _DEFAULT_ADVICE)
        version = ctx.discovery.technologies.get(row.get("product", ""), "")
        body = "<binary data hidden>" if row.get("binary") else mask(resp.body) if row.get("mask") else None
        return Finding(
            title=row["title"],
            bug_class=row["class"],
            severity=row["severity"],
            url=resp.url,
            method=resp.method,
            parameter=row["id"],
            confidence=row.get("confidence", "confirmed" if self.source == "signature" else "likely"),
            description=row.get("description") or f"{urlsplit(resp.url).path or '/'} answered HTTP {resp.status} with content that only this product or file has." + (f" Version: {version}." if version else ""),
            impact=row.get("impact") or impact,
            remediation=row.get("fix") or fix,
            cwe=row.get("cwe") or cwe,
            evidence=[resp.evidence(f"signature {row['id']}", body=body)],
            tags=[self.source, row["pack"], *([row["product"]] if row.get("product") else []), *row.get("tags", [])],
        )


@register
class SignatureCheck(_SignatureRunner):
    name = "signatures"
    bug_class = "exposure.admin_console"
    risk = "safe"
    order = 25
    description = "208 signatures: web server and app server consoles, open databases and DevOps services, leaked files, CMS and government systems"

    def rows(self, ctx: ScanContext) -> list[dict[str, Any]]:
        return list(bundled())


@register
class TemplateCheck(_SignatureRunner):
    name = "templates"
    bug_class = "component.known_vulnerability"
    risk = "active"
    order = 26
    source = "template"
    description = "Your own or imported templates from ~/.ombh/templates (see 'ombh templates import')"

    def rows(self, ctx: ScanContext) -> list[dict[str, Any]]:
        return user_templates()
