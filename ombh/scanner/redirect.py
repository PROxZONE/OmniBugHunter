"""Open redirect and SSRF (callback-confirmed) checks."""

from __future__ import annotations

import html
import re
from urllib.parse import urljoin, urlsplit

from ..http import Response
from ..models import Finding
from .analysis import clean, token
from .base import ScanContext, register
from .insertion import Point, PointCheck, baseline, describe, point_finding, send
from .oob import listener_for

REDIRECT_PARAMS = {
    "next", "url", "redirect", "redirect_uri", "redirecturl", "return", "returnurl",
    "returnto", "dest", "destination", "continue", "callback", "goto", "target", "r", "u", "to",
    "redir", "redirect_url", "return_url", "return_to", "returnuri", "return_path", "rurl", "forward",
    "forward_url", "go", "link", "out", "view", "ref", "service", "success_url", "cancel_url", "back",
    "backurl", "back_url", "checkout_url", "relaystate", "logout", "image_url", "domain", "uri", "path",
}
SSRF_PARAMS = {
    "url", "uri", "link", "src", "dest", "destination", "callback", "webhook", "image",
    "img", "fetch", "proxy", "host", "site", "domain", "file", "path", "page", "endpoint", "target",
    "feed", "rss", "xml", "wsdl", "remote", "load", "open", "preview", "avatar", "logo", "server",
    "address", "resource", "href", "data", "reference", "document", "pdf", "template", "import",
    "source", "u", "api", "ip", "port", "to", "include",
}
EVIL_HOST = "evil.ombh.invalid"
EVIL = f"https://{EVIL_HOST}/redirect"
_FETCH_ERRORS = re.compile(
    r"Connection refused|ECONNREFUSED|ENOTFOUND|getaddrinfo|Name or service not known|Could not resolve host|"
    r"nodename nor servname|No route to host|UnknownHostException|ConnectException|urlopen error|"
    r"No connection could be made|actively refused|php_network_getaddresses|no such host", re.I,
)


def _looks_like_address(value: str) -> bool:
    return re.match(r"(?:https?:)?//|/[\w-]|www\.", value) is not None


def _same_site(host: str, other: str) -> bool:
    return host.lower().rstrip(".") == other.lower().rstrip(".")


def browser_target(resp: Response) -> tuple[str, str]:
    """(where a browser goes next, how): Location header, Refresh header, meta refresh or script."""
    location = resp.header("location")
    if resp.status in (300, 301, 302, 303, 307, 308) and location:
        # Browsers drop tabs and newlines and read backslashes as slashes.
        return urljoin(resp.url, re.sub(r"[\t\r\n]", "", location).strip().replace("\\", "/")), "Location header"
    refresh = re.search(r"url\s*=\s*['\"]?([^'\";]+)", resp.header("refresh"), re.I)
    if refresh:
        return urljoin(resp.url, refresh.group(1).strip()), "Refresh header"
    if "html" not in resp.content_type:
        return "", ""
    meta = re.search(r"<meta[^>]+http-equiv\s*=\s*[\"']?refresh[\"']?[^>]*content\s*=\s*(\"[^\"]*\"|'[^']*')", resp.body, re.I)
    if meta:
        url = re.search(r"url\s*=\s*['\"]?([^'\"]+)", html.unescape(meta.group(1)[1:-1]), re.I)
        if url:
            return urljoin(resp.url, url.group(1).strip().replace("\\", "/")), "meta refresh"
    script = re.search(r"(?:window|document|top|self|parent)?\.?location(?:\.href)?\s*(?:=|\.(?:replace|assign)\()\s*([\"'])(.*?)\1", resp.body)
    if script:
        return urljoin(resp.url, script.group(2).strip().replace("\\", "/")), "script"
    return "", ""


@register
class OpenRedirectCheck(PointCheck):
    name = "open_redirect"
    bug_class = "redirect.open"
    risk = "active"
    methods = ("GET", "POST")
    description = "Open redirect through any parameter that ends up in a redirect, including common filter bypasses"

    def wants(self, ctx: ScanContext, point: Point) -> bool:
        low = point.name.lower()
        return ctx.deep or not ctx.quick or low in REDIRECT_PARAMS or "redirect" in low or "next" in low or _looks_like_address(point.value)

    def _hinted(self, point: Point) -> bool:
        low = point.name.lower().replace("-", "_")
        return low in REDIRECT_PARAMS or "redirect" in low or "next" in low or "return" in low or _looks_like_address(point.value)

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        own = urlsplit(point.ep.url).netloc
        base = baseline(ctx, point)
        payloads = [EVIL]
        if self._hinted(point) or base.header("location"):
            payloads += [
                f"//{EVIL_HOST}/redirect", f"/\\{EVIL_HOST}/redirect", f"https:{EVIL_HOST}/redirect",
                f"https://{own}@{EVIL_HOST}/redirect", f"https://{own}.{EVIL_HOST}/redirect", f"/%09/{EVIL_HOST}/redirect",
                f"https://{EVIL_HOST}/{own}", f"https://{EVIL_HOST}?{own}", f"https://{EVIL_HOST}#{own}", f"/{point.value.lstrip('/')}//{EVIL_HOST}",
            ]
        for payload in payloads:
            resp = send(ctx, point, payload)
            target, how = browser_target(resp)
            host = (urlsplit(target).hostname or "") if target else ""
            if not (_same_site(host, EVIL_HOST) or host.endswith("." + EVIL_HOST)):
                continue
            return point_finding(
                point,
                title="Open redirect",
                bug_class=self.bug_class,
                severity="medium",
                confidence="confirmed",
                description=f"{point.label.capitalize()} with value {describe(payload)} sends the browser to an attacker-controlled host ({how}).",
                impact="Phishing and OAuth token theft; can be chained with SSRF/allowlist bypasses.",
                remediation="Redirect only to relative paths or an allowlist of trusted hosts.",
                cwe="CWE-601",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                evidence=[resp.evidence(f"payload: {payload}")],
                tags=["open_redirect"],
            )
        return None


# Address of the topic list and a word that only appears there.
METADATA = (
    ("AWS or OpenStack", "http://169.254.169.254/latest/meta-data/", r"\bami-id\b|\binstance-id\b"),
    ("Alibaba Cloud", "http://100.100.100.200/latest/meta-data/", r"\binstance-id\b|\bregion-id\b"),
    ("DigitalOcean", "http://169.254.169.254/metadata/v1/", r"\bdroplet_id\b|\bvendor-data\b"),
)


@register
class SsrfCheck(PointCheck):
    name = "ssrf"
    bug_class = "ssrf.server_side_request"
    risk = "active"
    description = "Server-side request forgery confirmed by a callback listener, by making the server fetch one of its own pages, or by the topic list of the cloud metadata service"

    def wants(self, ctx: ScanContext, point: Point) -> bool:
        words = set(re.split(r"[^a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", point.name).lower()))
        return ctx.deep or bool(words & SSRF_PARAMS) or _looks_like_address(point.value)

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        base = baseline(ctx, point)
        if base.status == 0:
            return None
        found = self._fetches(ctx, point, base)
        return (self._metadata(ctx, point, base) if found or ctx.deep else None) or found

    def _metadata(self, ctx: ScanContext, point: Point, base: Response) -> Finding | None:
        """Can the cloud's own information service be read? Only the list of topics is asked for, never keys."""
        for cloud, address, pattern in METADATA:
            for payload in (address, *(address.replace("169.254.169.254", other) for other in ("2852039166", "[::ffff:a9fe:a9fe]") if ctx.deep and "169.254.169.254" in address)):
                resp = send(ctx, point, payload)
                hit = re.search(pattern, clean(resp.body, payload))
                if hit and not re.search(pattern, base.body):
                    return self._finding(point, "confirmed", f"The server fetched the information service of its cloud ({cloud}): the list contains {hit.group()!r}. Only the list of topics was read, no keys", [base.evidence("original value"), resp.evidence(f"payload: {payload}")], "critical")
        return None

    def _fetches(self, ctx: ScanContext, point: Point, base: Response) -> Finding | None:
        listener = listener_for(ctx)
        if listener:
            ticket = listener.ticket(point.label)
            without_scheme = ticket.url.split("://", 1)[1]
            for payload in (ticket.url, without_scheme) if ctx.deep else (ticket.url,):
                resp = send(ctx, point, payload)
                hits = listener.wait(ticket, 0.3 if not ctx.guard.policy.oob else 1.5)
                if hits:
                    return self._finding(point, "confirmed", f"The server fetched the supplied address; the callback listener received: {hits[0]}", [resp.evidence(f"callback address: {payload}"), {"notes": hits[0]}])
            return None
        return self._own_page(ctx, point, base) or self._messages(ctx, point, base)

    def _own_page(self, ctx: ScanContext, point: Point, base: Response) -> Finding | None:
        """Without a listener: does the answer contain a page of the target that this URL never shows itself?"""
        page = ctx.extra.get("home_page") or ctx.extra.setdefault("home_page", ctx.client.get(ctx.base_url))
        text = clean(page.body)
        if page.status != 200 or len(text) < 200:
            return None
        resp = send(ctx, point, ctx.base_url)
        other = send(ctx, point, f"{ctx.base_url.rstrip('/')}/{token('no')}")
        piece = text[len(text) // 3 : len(text) // 3 + 120]
        inside = piece in clean(resp.body) and piece not in clean(base.body) and piece not in clean(other.body)
        if resp.status in (301, 302, 303, 307, 308) or not inside:
            return None
        return self._finding(point, "confirmed", "The answer contains the site's own home page after its address was supplied, so the server fetched it", [base.evidence("original value"), resp.evidence(f"payload: {ctx.base_url}")])

    def _messages(self, ctx: ScanContext, point: Point, base: Response) -> Finding | None:
        closed = send(ctx, point, "http://127.0.0.1:1/")
        unknown = send(ctx, point, f"http://{token('x')}.invalid/")
        first, second = _FETCH_ERRORS.search(closed.body), _FETCH_ERRORS.search(unknown.body)
        if not first or not second or _FETCH_ERRORS.search(base.body) or first.group().lower() == second.group().lower():
            return None
        return self._finding(point, "likely", f"The server reports network errors for the supplied addresses ({first.group()!r} for a closed port, {second.group()!r} for an unknown name)", [closed.evidence("closed local port"), unknown.evidence("unknown host name")])

    def _finding(self, point: Point, confidence: str, proof: str, evidence: list, severity: str = "high") -> Finding:
        return point_finding(
            point,
            title="Server-side request forgery" + (" with access to cloud metadata" if severity == "critical" else ""),
            bug_class=self.bug_class,
            severity=severity,
            confidence=confidence,
            description=f"{proof}.",
            impact="Access to internal services, cloud metadata credentials and internal network scanning.",
            remediation="Allowlist outbound hosts and schemes, block private/link-local IP ranges after DNS resolution, disable redirects.",
            cwe="CWE-918",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
            evidence=evidence,
            tags=["ssrf"],
        )
