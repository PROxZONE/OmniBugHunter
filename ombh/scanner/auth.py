"""Authentication checks: user enumeration, missing rate limit, session fixation."""

from __future__ import annotations

import re
import statistics

from ..models import Finding
from .base import Check, ScanContext, register


def _full_url(ctx: ScanContext, url: str) -> str:
    if url.startswith("http"):
        return url
    return ctx.client.origin(ctx.base_url) + (url if url.startswith("/") else "/" + url)


@register
class AuthCheck(Check):
    name = "auth"
    bug_class = "auth"
    risk = "active"
    description = "User enumeration, absent rate limiting on login, session fixation"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._enumeration(ctx))
        findings.extend(self._rate_limit(ctx))
        findings.extend(self._session_fixation(ctx))
        return findings

    def _enumeration(self, ctx: ScanContext) -> list[Finding]:
        cfg = ctx.recipe.get("login")
        if not cfg:
            return []
        url = _full_url(ctx, cfg["url"])
        base = dict(cfg.get("json") or {})
        valid_user = cfg.get("valid_username")
        if not valid_user:
            # Enumeration compares a known-valid account against an invalid one;
            # without a valid_username there is nothing to compare, so skip
            # (rather than crashing on body.replace(None, ...)).
            return []
        invalid_user = cfg.get("invalid_username", "ombh-no-such-user-9f3a")
        wrong_pw = cfg.get("wrong_password", "ombh-wrong-password")
        password_key = cfg.get("password_field", "password")
        username_key = cfg.get("username_field", "username")

        def attempt(user: str):
            body = dict(base)
            body[username_key] = user
            body[password_key] = wrong_pw
            resp = ctx.client.post_json(url, body)
            return resp, resp.elapsed_ms

        valid_resp, valid_ms = attempt(valid_user)
        invalid_resp, invalid_ms = attempt(invalid_user)
        if valid_resp.status == 0 or invalid_resp.status == 0:
            return []
        if valid_resp.status in (429,) or invalid_resp.status in (429,):
            return []

        def normalize(resp) -> str:
            body = resp.body
            if resp.json is not None:
                body = str(resp.json)
            body = body.replace(valid_user, "<user>").replace(invalid_user, "<user>")
            return re.sub(r"\d+|(?:[0-9a-f]{8,})", "#", body)  # counters, times and request ids

        norm_valid, norm_invalid = normalize(valid_resp), normalize(invalid_resp)
        messages_differ = (valid_resp.status != invalid_resp.status) or (norm_valid != norm_invalid)
        timing_diff = False
        if not messages_differ and abs(valid_ms - invalid_ms) > 80:
            # One slow answer proves nothing: compare the middle of four more tries for each name.
            valid_times = [valid_ms] + [attempt(valid_user)[1] for _ in range(4)]
            invalid_times = [invalid_ms] + [attempt(invalid_user)[1] for _ in range(4)]
            valid_ms, invalid_ms = statistics.median(valid_times), statistics.median(invalid_times)
            timing_diff = abs(valid_ms - invalid_ms) > 80 and (min(valid_times) > max(invalid_times) or min(invalid_times) > max(valid_times))
        if not messages_differ and not timing_diff:
            return []
        how = []
        if messages_differ:
            how.append("different response body/status")
        if timing_diff:
            how.append(f"timing difference {valid_ms:.0f}ms vs {invalid_ms:.0f}ms")
        return [
            Finding(
                title="Username enumeration on login endpoint (invalid vs valid user differ)",
                bug_class="auth.user_enumeration",
                severity="medium",
                url=url,
                method="POST",
                parameter=username_key,
                confidence="confirmed" if messages_differ else "likely",
                description=(
                    "A wrong password for an existing user and a non-existent user produce different results "
                    f"({', '.join(how)}), letting attackers enumerate valid accounts."
                ),
                impact="Attackers can build lists of valid usernames for credential stuffing and phishing.",
                remediation="Return one generic 'invalid username or password' message and similar response time for both cases.",
                cwe="CWE-204",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                evidence=[
                    valid_resp.evidence(f"valid username, wrong password ({valid_ms:.0f}ms)"),
                    invalid_resp.evidence(f"invalid username ({invalid_ms:.0f}ms)"),
                ],
                tags=["auth", "enumeration"],
            )
        ]

    def _rate_limit(self, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        if not ctx.guard.allows("load"):
            return out
        for item in ctx.recipe.get("rate_limit", []) or []:
            url = _full_url(ctx, item["url"])
            method = item.get("method", "GET").upper()
            count = max(5, min(int(item.get("requests", 15)), 30))
            statuses = []
            for _ in range(count):
                resp = ctx.client.request(method, url, json_body=item.get("json"), identity=item.get("identity"))
                statuses.append(resp.status)
            if any(s in (429, 503) for s in statuses):
                continue
            if all(200 <= s < 400 for s in statuses):
                out.append(
                    Finding(
                        title=f"No rate limiting on {method} {item['url']} ({count} rapid requests accepted)",
                        bug_class="auth.missing_rate_limit",
                        severity=item.get("severity", "medium"),
                        url=url,
                        method=method,
                        parameter="",
                        confidence="likely",
                        description=f"{count} requests in quick succession all returned 2xx; no 429 was observed.",
                        impact="Brute force of credentials/OTPs and resource exhaustion.",
                        remediation="Apply per-account and per-IP rate limits with 429 responses and backoff.",
                        cwe="CWE-307",
                        evidence=[{"notes": f"statuses: {statuses}"}],
                        tags=["auth", "rate_limit"],
                    )
                )
        return out

    def _session_fixation(self, ctx: ScanContext) -> list[Finding]:
        cfg = ctx.recipe.get("session")
        if not cfg:
            return []
        login = cfg["login"]
        login_url = _full_url(ctx, login["url"])
        fixed_value = "ombh-fixed-session-0001"
        cookie_name = cfg.get("cookie_name", "sessionid")
        resp = ctx.client.post_json(
            login_url,
            login.get("json") or {},
            headers={"Cookie": f"{cookie_name}={fixed_value}"},
        )
        if resp.status == 0 or resp.status >= 400:
            return []
        set_cookie = resp.header("set-cookie")
        if set_cookie and fixed_value not in set_cookie:
            return []  # server issued a fresh session id; not fixable
        protected = cfg.get("protected")
        works = False
        if protected:
            pr = ctx.client.get(_full_url(ctx, protected["url"]), headers={"Cookie": f"{cookie_name}={fixed_value}"})
            works = 200 <= pr.status < 300
        return [
            Finding(
                title="Session fixation: server keeps attacker-supplied session cookie after login",
                bug_class="auth.session_fixation",
                severity="medium" if works else "low",
                url=login_url,
                method="POST",
                parameter=cookie_name,
                confidence="confirmed" if works else "likely",
                description=(
                    f"Logging in with a pre-set {cookie_name}={fixed_value} cookie did not rotate the session id "
                    + ("and the fixed cookie accesses the protected endpoint." if works else "(no new Set-Cookie issued).")
                ),
                impact="An attacker who plants a session cookie can hijack the victim's authenticated session.",
                remediation="Always regenerate the session identifier on login and privilege change.",
                cwe="CWE-384",
                evidence=[resp.evidence("login with attacker-supplied cookie")],
                tags=["auth", "session"],
            )
        ]
