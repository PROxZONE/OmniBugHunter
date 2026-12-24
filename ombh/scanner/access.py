"""Automatic access-control checks: missing login, object ownership, 403 bypass and hidden fields.

The ownership checks need two accounts of your own in the scope file (``identities``). They compare what
the owner, the other account and an anonymous visitor receive, so a public page is never reported.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import replace
from typing import Any, Iterator
from urllib.parse import quote, urlsplit

from ..http import Response
from ..models import Finding
from .analysis import clean, not_found, similarity, token
from .base import Check, DiscoveredEndpoint, ScanContext, register
from .insertion import Point, build_request
from .scan_utils import collect_targets, full_url

BOLA_READ = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
BOLA_WRITE = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"


def walk(node: Any, path: tuple = ()) -> Iterator[tuple[tuple, str, Any]]:
    """Every (path, key, value) inside a JSON document."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield path, str(key), value
            yield from walk(value, path + (key,))
    elif isinstance(node, list):
        for i, value in enumerate(node[:200]):
            yield from walk(value, path + (i,))


def harvest(ctx: ScanContext) -> dict[str, list[str]]:
    """Identifiers seen in answers, by field name, for use in addresses such as /orders/{order_id}."""
    values: dict[str, dict[str, None]] = defaultdict(dict)
    responses = list(ctx.discovery.responses) + [r for pages in ctx.discovery.seen_as.values() for r in pages.values()]
    for resp in responses:
        for _, key, value in walk(resp.json) if resp.json is not None else ():
            if isinstance(value, (str, int)) and not isinstance(value, bool) and 0 < len(str(value)) <= 80:
                values[key.lower().replace("_", "").replace("-", "")][str(value)] = None
    return {k: list(v)[:12] for k, v in values.items()}


def with_values(ep: DiscoveredEndpoint, values: dict[str, str]) -> DiscoveredEndpoint:
    """The same endpoint with other path values."""
    url = ep.url
    split = urlsplit(url)
    segments = split.path.split("/")
    for name, new in values.items():
        old = ep.path_params.get(name, "")
        for i, segment in enumerate(segments):
            if segment in (old, quote(old, safe="")):
                segments[i] = quote(new, safe="")
                break
    return replace(ep, url=split._replace(path="/".join(segments)).geturl(), path_params={**ep.path_params, **values})


def candidates(ep: DiscoveredEndpoint, known: dict[str, list[str]], limit: int = 6) -> list[DiscoveredEndpoint]:
    """The endpoint filled with identifiers that really exist on the target."""
    if not ep.path_params:
        return [ep]
    name = list(ep.path_params)[-1]
    flat = name.lower().replace("_", "").replace("-", "")
    parent = urlsplit(ep.url).path.rstrip("/").split("/")
    before = parent[-2].rstrip("s").lower() if len(parent) > 2 else ""
    found = known.get(flat) or known.get(before + "id") or (known.get("id") if flat.endswith("id") else None) or known.get(flat.removeprefix(before)) or []
    return [with_values(ep, {name: value}) for value in found[:limit]] + [ep]


def ask(ctx: ScanContext, ep: DiscoveredEndpoint, identity: str = "", body: Any = None) -> Response:
    """Send the endpoint's own example request as the given account ('' = not logged in)."""
    plain = replace(ep, identity=identity, json=ep.json if body is None else body)
    args = build_request(Point(plain, "none", "", ""), "")
    return ctx.client.request(ep.method, args.pop("url"), **args)


def _useful(resp: Response) -> bool:
    return 200 <= resp.status < 300 and len(resp.body.strip()) > 2


def _markers(ctx: ScanContext) -> dict[str, set[str]]:
    """Texts that belong to one account only: its name, email or user id."""
    out: dict[str, set[str]] = {}
    for name, info in ctx.guard.policy.identities.items():
        own = {str(info[k]) for k in ("username", "email", "user_id", "id") if info.get(k)}
        out[name] = {m for m in own | {name} if len(m) >= 3}
    return out


def _mentions(body: str, markers: set[str]) -> str:
    return next((m for m in markers if re.search(rf"(?<![A-Za-z0-9]){re.escape(m)}(?![A-Za-z0-9])", body)), "")


@register
class MissingAuthCheck(Check):
    name = "missing_auth"
    bug_class = "access_control.missing_authentication"
    risk = "safe"
    order = 30
    description = "Pages and API calls that need a login on paper but answer anonymous visitors with data"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: dict[str, Finding] = {}
        known = harvest(ctx)
        secured = [e for e in collect_targets(ctx) if e.method == "GET" and e.secured]
        for ep, resp in ctx.flat_map(lambda e: [(e, ask(ctx, c)) for c in candidates(e, known, 1)[:1]], secured):
            if _useful(resp) and resp.json not in (None, {}, []) and not not_found(ctx).is_missing(resp):
                findings[ep.url] = self._finding(resp, "The API description marks this call as login-only, but it returns data without any login")
        for identity, pages in ctx.discovery.seen_as.items():
            anonymous = {r.url: r for r in ctx.discovery.responses if not r.request_headers.get("Authorization")}
            own = _markers(ctx).get(identity, set())
            for url, resp in pages.items():
                mark = _mentions(resp.body, own) if _useful(resp) else ""
                if not mark or url in findings:
                    continue
                other = anonymous.get(url)
                other = other if other is not None and not _has_login(other, ctx, identity) else ctx.client.get(url)
                if _useful(other) and _mentions(other.body, {mark}) and similarity(clean(resp.body), clean(other.body)) > 0.95 and re.search(r"/(?:me|profile|account|my|user|settings|dashboard|admin)\b", urlsplit(url).path, re.I):
                    findings[url] = self._finding(other, f"Personal data of account '{identity}' ({mark}) is returned without any login")
        return list(findings.values())

    def _finding(self, resp: Response, proof: str) -> Finding:
        return Finding(
            title=f"Missing authentication on {urlsplit(resp.url).path}",
            bug_class=self.bug_class,
            severity="high",
            url=resp.url,
            method=resp.method,
            confidence="confirmed",
            description=f"{proof}.",
            impact="Anyone on the internet can read data that is meant for logged-in users.",
            remediation="Check the login on the server for every restricted route; deny by default.",
            cwe="CWE-306",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            evidence=[resp.evidence("anonymous request")],
            tags=["access_control", "authentication"],
        )


def _has_login(resp: Response, ctx: ScanContext, identity: str) -> bool:
    return any(resp.request_headers.get(k) == v for k, v in ctx.guard.identity_headers(identity).items())


@register
class AutoBolaCheck(Check):
    name = "bola"
    bug_class = "access_control.bola"
    risk = "active"
    order = 30
    description = "Broken object-level authorization: one of your accounts reads objects that carry the other account's name"

    def run(self, ctx: ScanContext) -> list[Finding]:
        names = list(ctx.guard.policy.identities)[:2]
        if len(names) < 2:
            return []
        markers, known = _markers(ctx), harvest(ctx)
        targets = [e for e in collect_targets(ctx) if e.method == "GET" and (e.path_params or e.params or re.search(r"/(?:\d+|[0-9a-f-]{36})(?:/|$)", urlsplit(e.url).path))]
        listed = {full_url(ctx, i["url"]) for i in ctx.recipe.get("idor") or [] if i.get("url")}  # the idor check covers these
        targets = [e for e in targets if e.url not in listed]
        jobs = {c.url + repr(sorted(c.form_fields.items())): c for e in targets for c in candidates(e, known)}
        findings: dict[str, Finding] = {}

        def probe(ep: DiscoveredEndpoint) -> tuple[DiscoveredEndpoint, str, str, str, Response, Response] | None:
            answers = {n: ask(ctx, ep, n) for n in names}
            if not all(_useful(r) for r in answers.values()):
                return None
            for owner, other in (names, names[::-1]):
                mark = _mentions(answers[owner].body, markers[owner])
                if not mark or not _mentions(answers[other].body, {mark}) or _mentions(answers[other].body, markers[other]):
                    continue
                public = ask(ctx, ep)
                if _useful(public) and _mentions(public.body, {mark}):
                    return None  # everybody may see it
                return ep, owner, other, mark, answers[owner], answers[other]
            return None

        for hit in ctx.map(probe, list(jobs.values())[: 40 if not ctx.deep else 200]):
            if not hit:
                continue
            ep, owner, other, mark, owner_resp, other_resp = hit
            template = re.sub(r"\d+", "0", urlsplit(ep.url).path) if not ep.path_params else urlsplit(with_values(ep, {k: "x" for k in ep.path_params}).url).path
            findings.setdefault(
                template,
                Finding(
                    title=f"BOLA: account '{other}' can read data of '{owner}' at {urlsplit(ep.url).path}",
                    bug_class=self.bug_class,
                    severity="high",
                    url=ep.url,
                    method="GET",
                    parameter=next(iter(reversed(ep.path_params)), ""),
                    confidence="confirmed",
                    description=f"The object belongs to '{owner}' (it contains {mark!r}). Account '{other}' receives it too, while an anonymous visitor does not. The server checks that you are logged in, but not whose object it is.",
                    impact="Any user can read other users' private data by changing an identifier.",
                    remediation="Check on every request that the object belongs to the logged-in user.",
                    cwe="CWE-639",
                    cvss_vector=BOLA_READ,
                    evidence=[owner_resp.evidence(f"owner '{owner}'"), other_resp.evidence(f"other account '{other}'")],
                    tags=["bola", "idor", "access_control"],
                ),
            )
        return list(findings.values())


@register
class BolaWriteCheck(Check):
    name = "bola_write"
    bug_class = "access_control.bola_write"
    risk = "intrusive"
    needs = ("state_change", "intrusive")
    order = 80
    description = "One of your test accounts changes the other test account's object (changes data of your own two accounts only)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        names = list(ctx.guard.policy.identities)[:2]
        if len(names) < 2:
            return []
        attacker, victim = names
        marks = _markers(ctx)[victim]
        findings = []
        for ep in collect_targets(ctx):
            if ep.method not in ("PUT", "PATCH") or not ep.path_params:
                continue
            name = next((k for k in ep.path_params if re.search(r"user|account|member|owner|customer|email|login|name", k, re.I)), "")
            if not name:
                continue
            for mark in marks:
                target, missing = with_values(ep, {name: mark}), with_values(ep, {name: token("nobody")})
                if ask(ctx, target).status not in (401, 403) or 200 <= ask(ctx, missing, attacker).status < 300:
                    continue  # open to everyone, or answers success for objects that do not exist
                resp = ask(ctx, target, attacker)
                if not 200 <= resp.status < 300:
                    continue
                findings.append(
                    Finding(
                        title=f"BOLA: account '{attacker}' can change '{victim}' at {urlsplit(target.url).path}",
                        bug_class=self.bug_class,
                        severity="critical" if re.search(r"pass|email|role|phone|mfa|otp", target.url + json.dumps(ep.json or ""), re.I) else "high",
                        url=target.url,
                        method=ep.method,
                        parameter=name,
                        confidence="confirmed",
                        description=f"'{attacker}' sent a change for '{victim}' and got HTTP {resp.status}. The same request fails without login and for an account that does not exist.",
                        impact="Any user can take over or change other accounts.",
                        remediation="Take the account from the session, not from the address, and check ownership before every write.",
                        cwe="CWE-639",
                        cvss_vector=BOLA_WRITE,
                        evidence=[resp.evidence(f"'{attacker}' changes '{victim}'")],
                        tags=["bola", "access_control", "account_takeover"],
                    )
                )
                break
        return findings


PRIVILEGED = {"admin": True, "is_admin": True, "isAdmin": True, "role": "admin", "is_staff": True, "is_superuser": True}


@register
class HiddenFieldCheck(Check):
    name = "hidden_fields"
    bug_class = "access_control.mass_assignment"
    risk = "intrusive"
    needs = ("state_change", "intrusive")
    order = 80
    description = "Mass assignment found automatically: creates a test record with extra admin fields and looks for them in the site's answers"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings = []
        readers = [e for e in collect_targets(ctx) if e.method == "GET" and not e.path_params and not e.params][:20]
        for ep in [e for e in collect_targets(ctx) if e.method == "POST" and isinstance(e.json, dict) and e.json][:15]:
            if re.search(r"login|signin|token|search|graphql|query", urlsplit(ep.url).path, re.I):
                continue
            mark = token("ombh")
            body = {k: self._unique(k, v, mark) for k, v in ep.json.items()}
            identity = ep.identity or (next(iter(ctx.guard.policy.identities), "") if ep.secured else "")
            made = ask(ctx, ep, identity, {**PRIVILEGED, **body})
            if not 200 <= made.status < 300:
                continue
            hit = self._stored(made, mark) or next((h for h in (self._stored(ask(ctx, r, r.identity), mark) for r in readers) if h), None)
            if not hit:
                continue
            field, resp = hit
            findings.append(
                Finding(
                    title=f"Mass assignment: '{field}' can be set at {urlsplit(ep.url).path}",
                    bug_class=self.bug_class,
                    severity="critical",
                    url=ep.url,
                    method="POST",
                    parameter=field,
                    confidence="confirmed",
                    description=f"A record created with the undocumented field {field}={PRIVILEGED[field]!r} was saved with that value, as {resp.url} shows. Please delete the test record '{mark}'.",
                    impact="Anyone can create an administrator account or raise their own rights.",
                    remediation="Accept only a fixed list of fields; never copy a request body into a database record.",
                    cwe="CWE-915",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    evidence=[made.evidence("record created with extra fields"), resp.evidence("the extra field was saved", body=json.dumps(_record_with(resp.json, mark)))],
                    tags=["mass_assignment", "access_control"],
                )
            )
        return findings

    @staticmethod
    def _unique(key: str, value: Any, mark: str) -> Any:
        if not isinstance(value, str) or re.search(r"date|url|type|status|phone|currency|country|lang", key, re.I):
            return value
        return f"{mark}@example.com" if "mail" in key.lower() else mark

    @staticmethod
    def _stored(resp: Response, mark: str) -> tuple[str, Response] | None:
        record = _record_with(resp.json, mark)
        if record:
            for field, wanted in PRIVILEGED.items():
                if record.get(field) == wanted or str(record.get(field)).lower() == str(wanted).lower():
                    return field, resp
        return None


def _record_with(node: Any, mark: str) -> dict | None:
    """The innermost JSON object that holds our unique text."""
    if isinstance(node, dict):
        if any(isinstance(v, str) and mark in v for v in node.values()):
            return node
        node = list(node.values())
    if isinstance(node, list):
        return next((hit for hit in (_record_with(v, mark) for v in node) if hit), None)
    return None


@register
class ForbiddenBypassCheck(Check):
    name = "forbidden_bypass"
    bug_class = "access_control.forbidden_bypass"
    risk = "active"
    order = 60
    description = "Ways around a 401/403 page: path tricks, URL-rewrite headers, trusted-proxy headers and other HTTP methods"

    PATHS = ("/admin", "/administrator", "/manager", "/management", "/console", "/internal", "/private", "/api/admin", "/server-status", "/actuator")
    HEADERS = (
        {"X-Original-URL": "{path}"}, {"X-Rewrite-URL": "{path}"}, {"X-Forwarded-For": "127.0.0.1"}, {"X-Real-IP": "127.0.0.1"},
        {"X-Forwarded-Host": "localhost"}, {"X-Custom-IP-Authorization": "127.0.0.1"}, {"X-Originating-IP": "127.0.0.1"}, {"Referer": "{url}"},
    )

    def run(self, ctx: ScanContext) -> list[Finding]:
        origin = ctx.client.origin(ctx.base_url)
        urls = [r.url for r in ctx.discovery.responses if r.status in (401, 403) and r.method == "GET"] + ctx.discovery.robots
        urls += [origin + p for p in self.PATHS]
        unique = {u.split("?", 1)[0].rstrip("/"): u for u in reversed(urls)}  # /admin and /admin/ are one page
        return [f for f in ctx.map(lambda u: self._probe(ctx, u), list(reversed(unique.values()))[: 60 if ctx.deep else 20]) if f]

    def _probe(self, ctx: ScanContext, url: str) -> Finding | None:
        blocked = ctx.client.get(url)
        split = urlsplit(url)
        path = split.path.rstrip("/")
        if blocked.status not in (401, 403) or not path:
            return None
        head, _, last = path.rpartition("/")
        variants = [f"{path}/.", f"{path}//", f"/.{path}", f"{path}%20", f"{path}%09", f"{path};/", f"{path}..;/", f"{head}/%2e/{last}", f"{head}//{last}", f"{head}/{last.upper()}", f"{path}.json", f"{path}?", f"{path}%23"]
        tries: list[tuple[str, str, dict[str, str], str]] = [("GET", split._replace(path="").geturl() + v, {}, f"address {v}") for v in variants]
        for template in self.HEADERS:
            headers = {k: v.format(path=path, url=url) for k, v in template.items()}
            target = f"{split.scheme}://{split.netloc}/" if "{path}" in str(template) else url
            tries.append(("GET", target, headers, "header " + ", ".join(f"{k}: {v}" for k, v in headers.items())))
        tries += [(m, url, {"Content-Length": "0"} if m == "POST" else {}, f"method {m}") for m in ("POST", "HEAD", "OMBH")]
        home = clean(ctx.client.get(f"{split.scheme}://{split.netloc}/").body)
        for method, target, headers, how in tries:
            if method == "POST" and not ctx.guard.allows("state_change"):
                continue
            resp = ctx.client.request(method, target, headers=headers)
            text = clean(resp.body)
            if not 200 <= resp.status < 300 or method == "HEAD" or len(text) < 20:
                continue
            if similarity(text, home) > 0.9 or similarity(text, clean(blocked.body)) > 0.9 or not_found(ctx).is_missing(resp):
                continue
            # The way in must keep working, and the front door must still be closed.
            again, still = ctx.client.request(method, target, headers=headers), ctx.client.get(url)
            if again.status != resp.status or still.status not in (401, 403):
                continue
            return Finding(
                title=f"Access restriction on {path} can be bypassed",
                bug_class=self.bug_class,
                severity="high",
                url=url,
                method=method,
                parameter=how,
                confidence="likely",
                description=f"A normal request gets HTTP {blocked.status}. The same page answers HTTP {resp.status} with content when using {how}.",
                impact="Restricted pages, often administration, can be opened by anyone.",
                remediation="Enforce access rules in the application, normalise addresses before checking them, and ignore client-supplied proxy headers.",
                cwe="CWE-863",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                evidence=[blocked.evidence("normal request"), resp.evidence(how)],
                tags=["access_control", "403-bypass"],
            )
        return None
