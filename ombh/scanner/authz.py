"""Authorization checks driven by the recipe: IDOR/BOLA, forced browsing and mass assignment."""

from __future__ import annotations

from typing import Any

from ..models import Finding
from .analysis import clean, similarity
from .base import Check, ScanContext, register
from .scan_utils import full_url
MASS_ASSIGN_FIELDS = {
    "is_admin": [True, 1, "true"],
    "admin": [True, 1],
    "role": ["admin", "administrator", "superuser"],
    "is_staff": [True],
    "verified": [True],
    "email_verified": [True],
    "balance": [999999],
    "credits": [999999],
    "account_type": ["premium", "enterprise"],
    "plan": ["enterprise", "premium"],
}


@register
class IdorCheck(Check):
    name = "idor"
    bug_class = "access_control.idor"
    risk = "active"
    description = "IDOR/BOLA and broken function-level authorization using two identities from the scope file"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for item in ctx.recipe.get("idor", []) or []:
            findings.append(self._check_idor(ctx, item))
        for item in ctx.recipe.get("authz", []) or []:
            findings.append(self._check_forced_url(ctx, item))
        findings.extend(self._mass_assignment(ctx))
        return [f for f in findings if f is not None]

    def _check_idor(self, ctx: ScanContext, item: dict[str, Any]) -> Finding | None:
        url = full_url(ctx, item["url"])
        method = item.get("method", "GET").upper()
        owner = item["owner"]
        attacker = item["attacker"]
        owner_resp = ctx.client.request(method, url, identity=owner, json_body=item.get("json"))
        if not owner_resp.ok or owner_resp.status == 0:
            return None
        attacker_resp = ctx.client.request(method, url, identity=attacker, json_body=item.get("json"))
        if not 200 <= attacker_resp.status < 300 or len(attacker_resp.body.strip()) < 2:
            return None
        # A "200 OK, access denied" page is not a leak: the other account must receive the owner's data.
        if similarity(clean(owner_resp.body), clean(attacker_resp.body)) < 0.8:
            return None
        return Finding(
            title=f"IDOR: identity '{attacker}' can access '{owner}' resource at {item['url']}",
            bug_class=self.bug_class,
            severity="high",
            url=url,
            method=method,
            parameter=item.get("parameter", url.rstrip("/").split("/")[-1]),
            confidence="confirmed",
            description=(
                f"Requesting {item['url']} as '{owner}' returns 200, and repeating the same request as "
                f"'{attacker}' also returns HTTP {attacker_resp.status} with the owner's data. "
                "Object ownership is not enforced server-side."
            ),
            impact="Any authenticated user can read or modify other users' private data (horizontal privilege escalation).",
            remediation="Enforce object-level authorization on every request: verify the object belongs to the session user.",
            cwe="CWE-639",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
            evidence=[
                owner_resp.evidence(f"owner '{owner}'"),
                attacker_resp.evidence(f"attacker '{attacker}'"),
            ],
            tags=["idor", "bola", "access_control"],
        )

    def _check_forced_url(self, ctx: ScanContext, item: dict[str, Any]) -> Finding | None:
        url = full_url(ctx, item["url"])
        identity = item.get("identity")
        resp = ctx.client.request(item.get("method", "GET").upper(), url, identity=identity)
        if 200 <= resp.status < 300 and not any(w in resp.body.lower() for w in item.get("deny_markers", ["access denied", "forbidden"])):
            marker = item.get("expect_marker")
            if marker and marker.lower() not in resp.body.lower():
                return None
            return Finding(
                title=f"Broken access control: '{item.get('label', item['url'])}' reachable as '{identity}'",
                bug_class="access_control.forced_browsing",
                severity=item.get("severity", "high"),
                url=url,
                method=item.get("method", "GET"),
                parameter=item.get("parameter", ""),
                confidence="likely",
                description=f"Identity '{identity}' received HTTP {resp.status} for a restricted endpoint.",
                impact="Privileged functionality is accessible to lower-privileged users.",
                remediation="Enforce role checks server-side on every restricted route.",
                cwe="CWE-862",
                evidence=[resp.evidence(f"identity '{identity}'")],
                tags=["access_control", "forced_browsing"],
            )
        return None

    def _mass_assignment(self, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        for item in ctx.recipe.get("mass_assignment", []) or []:
            url = full_url(ctx, item["url"])
            method = item.get("method", "PATCH").upper()
            identity = item.get("identity")
            base = dict(item.get("json") or {})
            fields = item.get("fields") or list(MASS_ASSIGN_FIELDS.keys())
            payload = dict(base)
            for f in fields:
                if f in MASS_ASSIGN_FIELDS:
                    payload[f] = MASS_ASSIGN_FIELDS[f][0]
            resp = ctx.client.request(method, url, json_body=payload, identity=identity)
            if resp.status == 0 or resp.status >= 400:
                continue
            reflected = _find_reflected(resp.json, payload)
            if not reflected:
                continue
            fname, sent = reflected
            probe = ctx.client.request(method, url, identity=identity)
            persisted = probe.json if probe.json is not None else probe.body
            if isinstance(persisted, (dict, list)):
                flat = {k.lower(): v for _, k, v in _walk_kv(persisted) if isinstance(k, str)}
                ok = flat.get(fname.lower()) in (sent, True, 1, "admin", "administrator", str(sent).lower(), "true")
            else:
                ok = str(sent).lower() in str(persisted).lower()
            out.append(
                Finding(
                    title=f"Mass assignment: client can set '{fname}' on {item['url']}",
                    bug_class="access_control.mass_assignment",
                    severity="high" if fname.lower() in ("is_admin", "admin", "role", "is_staff") else "medium",
                    url=url,
                    method=method,
                    parameter=fname,
                    confidence="confirmed" if ok else "likely",
                    description=(
                        f"Sending {fname}={sent!r} in the request body was reflected in the response"
                        + (" and persisted on re-read." if ok else "; manual verification recommended.")
                    ),
                    impact="Attackers can elevate privileges (role=admin), inflate balance/credits or bypass verification.",
                    remediation="Use explicit allowlists (DTOs / serializers) for writable fields; never bind request bodies to models directly.",
                    cwe="CWE-915",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                    evidence=[resp.evidence(f"body included {fname}={sent!r}")],
                    tags=["mass_assignment", "access_control"],
                )
            )
        return out


def _walk_kv(obj: Any, path: tuple = ()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield path + (k,), k, v
            yield from _walk_kv(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk_kv(v, path + (i,))


def _find_reflected(payload: Any, sent: dict[str, Any]) -> tuple[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    flat = {k.lower(): v for _, k, v in _walk_kv(payload) if isinstance(k, str)}
    for key, value in sent.items():
        if key.lower() in MASS_ASSIGN_FIELDS:
            got = flat.get(key.lower())
            if got == value or str(got).lower() == str(value).lower():
                return key, value
    return None
