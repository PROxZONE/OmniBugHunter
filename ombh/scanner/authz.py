"""Authorization checks: IDOR/BOLA, forced browsing, mass assignment, JWT weaknesses."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from ..models import Finding, redact_text
from .base import Check, ScanContext, register

WEAK_JWT_SECRETS = [
    "secret", "password", "123456", "changeme", "jwtsecret", "your-256-bit-secret",
    "supersecret", "mysecret", "key", "test", "admin", "token", "qwerty", "letmein",
]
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


def _full_url(ctx: ScanContext, url: str) -> str:
    if url.startswith("http"):
        return url
    return ctx.client.origin(ctx.base_url) + (url if url.startswith("/") else "/" + url)


def _b64url_decode(part: str) -> bytes:
    part += "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part.encode())


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwt_claims(token: str) -> tuple[dict, dict, str] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
        return header, payload, parts[2]
    except Exception:
        return None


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
        url = _full_url(ctx, item["url"])
        method = item.get("method", "GET").upper()
        owner = item["owner"]
        attacker = item["attacker"]
        owner_resp = ctx.client.request(method, url, identity=owner, json_body=item.get("json"))
        if not owner_resp.ok or owner_resp.status == 0:
            return None
        attacker_resp = ctx.client.request(method, url, identity=attacker, json_body=item.get("json"))
        if attacker_resp.status == 0 or attacker_resp.status in (401, 403):
            return None
        if not (200 <= attacker_resp.status < 300):
            return None
        if len(attacker_resp.body.strip()) < 2:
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
        url = _full_url(ctx, item["url"])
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
            url = _full_url(ctx, item["url"])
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


@register
class JwtCheck(Check):
    name = "jwt"
    bug_class = "auth.jwt"
    risk = "active"
    description = "JWT: alg=none acceptance, weak HS256 secret, expired token acceptance"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        tokens: list[str] = list(ctx.guard.policy.tokens)
        jwt_cfg = ctx.recipe.get("jwt") or {}
        tokens += list(jwt_cfg.get("tokens") or [])
        protected = jwt_cfg.get("protected_url")
        protected_url = _full_url(ctx, protected) if protected else None
        if not tokens:
            return findings
        for token in tokens:
            parsed = _jwt_claims(token)
            if not parsed:
                continue
            header, payload, signature = parsed
            alg = header.get("alg", "")
            exp = payload.get("exp")
            if isinstance(exp, (int, float)) and exp < time.time() and protected_url:
                resp = ctx.client.get(protected_url, headers={"Authorization": f"Bearer {token}"})
                if 200 <= resp.status < 300:
                    findings.append(
                        Finding(
                            title="Expired JWT still accepted",
                            bug_class="auth.jwt_expired_accepted",
                            severity="medium",
                            url=protected_url,
                            method="GET",
                            parameter="Authorization",
                            confidence="confirmed",
                            description="The supplied JWT has exp in the past; the protected endpoint still returned 200.",
                            impact="Revoked or expired sessions remain valid indefinitely.",
                            remediation="Validate exp/nbf in JWT verification middleware.",
                            cwe="CWE-613",
                            evidence=[resp.evidence("expired token accepted")],
                            tags=["jwt", "auth"],
                        )
                    )
            if protected_url and alg.upper() == "NONE":
                forged = _forge_alg_none(token, payload)
                resp = ctx.client.get(protected_url, headers={"Authorization": f"Bearer {forged}"})
                if 200 <= resp.status < 300:
                    findings.append(
                        Finding(
                            title="JWT alg=none accepted: authentication bypass",
                            bug_class="auth.jwt_alg_none",
                            severity="critical",
                            url=protected_url,
                            method="GET",
                            parameter="Authorization",
                            confidence="confirmed",
                            description="A JWT with header alg=none and an empty signature was accepted by the protected endpoint.",
                            impact="Anyone can forge tokens for any user, including admins.",
                            remediation="Pin the accepted algorithm in verification; never accept 'none' or use the token's alg.",
                            cwe="CWE-347",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            evidence=[resp.evidence("forged alg=none token")],
                            tags=["jwt", "auth_bypass"],
                        )
                    )
            if alg.upper().startswith("HS"):
                secret = _crack_hs(token, alg)
                if secret:
                    findings.append(
                        Finding(
                            title=f"JWT signed with weak secret ({secret!r})",
                            bug_class="auth.jwt_weak_secret",
                            severity="high",
                            url=protected_url or ctx.base_url,
                            method="GET",
                            parameter="Authorization",
                            confidence="confirmed",
                            description=f"The HS256 signature verifies with the common secret {secret!r}, allowing token forgery.",
                            impact="Attackers can mint valid tokens for any user.",
                            remediation="Use a long random secret (>= 32 bytes) per environment and rotate it.",
                            cwe="CWE-521",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            evidence=[{"notes": f"offline HMAC check against {len(WEAK_JWT_SECRETS)} common secrets"}],
                            tags=["jwt", "weak_secret"],
                        )
                    )
            if header.get("alg", "").lower() == "none" and not protected_url:
                findings.append(
                    Finding(
                        title="JWT uses alg=none and has no signature",
                        bug_class="auth.jwt_alg_none",
                        severity="high",
                        url=ctx.base_url,
                        method="GET",
                        parameter="Authorization",
                        confidence="likely",
                        description="The token header declares alg=none; set recipe.jwt.protected_url to confirm acceptance.",
                        impact="Potential authentication bypass.",
                        remediation="Pin algorithm during verification.",
                        cwe="CWE-347",
                        evidence=[],
                        tags=["jwt"],
                    )
                )
        return findings


def _forge_alg_none(token: str, payload: dict) -> str:
    header = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    body = token.split(".")[1]
    return f"{header}.{body}."


def _crack_hs(token: str, alg: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg.upper())
    if not digest:
        return None
    try:
        sig = _b64url_decode(parts[2])
    except Exception:
        return None
    for secret in WEAK_JWT_SECRETS:
        if hmac.compare_digest(hmac.new(secret.encode(), signing_input, digest).digest(), sig):
            return secret
    return None
