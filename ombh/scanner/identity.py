"""Login systems beyond passwords: OAuth, SAML, one-time codes, session numbers, encrypted cookies and multi-step processes.

Tests that need an account or a captured message only run when the recipe describes them, and they use the
accounts named there. Wrong one-time codes are limited to a handful, sent to the tester's own account.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import re
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from ..http import Response
from ..models import Finding
from .analysis import clean, similarity, token
from .base import Check, ScanContext, register
from .business import _find_total, _is_accepted
from .insertion import Point, PointCheck, baseline, point_finding, send
from .scan_utils import full_url, in_scope

EVIL = "https://ombh-redirect.example"
_TAKEOVER_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"


# --- OAuth ------------------------------------------------------------------------------


def _authorize_links(ctx: ScanContext) -> list[str]:
    """Addresses that start an OAuth or OpenID Connect login."""
    found = [full_url(ctx, item if isinstance(item, str) else item["url"]) for item in ctx.recipe.get("oauth") or []]
    for resp in ctx.discovery.responses:
        texts = [resp.header("location"), *re.findall(r"""["']([^"'<>\s]*client_id=[^"'<>\s]*)["']""", resp.body.replace("&amp;", "&"))]
        found += [urljoin(resp.url, t) for t in texts if "client_id=" in t and "redirect_uri=" in t]
    found += [urljoin(ctx.base_url, t) for _, code in ctx.discovery.inline_scripts for t in re.findall(r"""["'`]([^"'`\s]*client_id=[^"'`\s]*redirect_uri=[^"'`\s]*)["'`]""", code)]
    return list(dict.fromkeys(u for u in found if "${" not in u))


@register
class OauthCheck(Check):
    name = "oauth"
    bug_class = "auth.oauth"
    risk = "active"
    description = "OAuth and OpenID Connect logins: codes sent to a foreign address (redirect_uri), missing state, missing PKCE and tokens in the address bar"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        for link in _authorize_links(ctx):
            split = urlsplit(link)
            fields = dict(parse_qsl(split.query, keep_blank_values=True))
            key = (split.path, fields.get("client_id", ""))
            if key in seen:
                continue
            seen.add(key)
            findings += self._reading(link, fields)
            if in_scope(ctx, link):
                hit = self._redirect(ctx, split, fields)
                if hit:
                    findings.append(hit)
        return findings

    def _reading(self, link: str, fields: dict[str, str]) -> list[Finding]:
        out = []
        kind = fields.get("response_type", "code")
        if not fields.get("state") and not (fields.get("nonce") and "id_token" in kind) and not fields.get("code_challenge"):
            out.append(self._finding(link, "state", "low", "likely", "OAuth login without state or PKCE", "The login link has no state value and no PKCE challenge, so the site cannot tell whether the answer belongs to the visitor who started the login.",
                                     "An attacker can log a victim into the attacker's account, or link their own login to the victim's account.", "Send a random state value that is bound to the session, and use PKCE.", "CWE-352"))
        if re.search(r"\btoken\b", kind):
            out.append(self._finding(link, "response_type", "low", "likely", "OAuth sends access tokens in the address (implicit flow)", f"The login asks for response_type={kind}, so the token travels in the address and can end up in history, logs and referrers.",
                                     "Tokens leak more easily and can be reused by others.", "Use the authorization code flow with PKCE (response_type=code).", "CWE-598"))
        elif kind == "code" and not fields.get("code_challenge") and fields.get("state"):
            out.append(self._finding(link, "code_challenge", "info", "likely", "OAuth login without PKCE", "The login uses a code without a PKCE challenge. The current OAuth security advice (RFC 9700) asks for it.",
                                     "A stolen code can be exchanged by somebody else.", "Add code_challenge with method S256.", "CWE-345"))
        return out

    def _redirect(self, ctx: ScanContext, split: Any, fields: dict[str, str]) -> Finding | None:
        original = fields.get("redirect_uri", "")
        if not original:
            return None

        def ask(**changed: str) -> Response:
            return ctx.client.get(urlunsplit((split.scheme, split.netloc, split.path, urlencode({**fields, **changed}, quote_via=quote), "")))

        normal, refused = ask(), ask(client_id=token("client"))
        if normal.status == 0 or normal.status >= 400:
            return None
        host = urlsplit(original).hostname or ""
        evil = urlsplit(EVIL).hostname or ""
        tries = {
            "a completely different address": f"{EVIL}/callback", "the real host as a prefix": f"https://{host}.{evil}/callback", "the real host as a user name": f"https://{host}@{evil}/callback",
            "a backslash": f"{EVIL}\\@{host}/callback", "the real address as a query": f"{EVIL}/?{original}",
        }
        for how, address in list(tries.items())[: None if ctx.deep else 3]:
            resp = ask(redirect_uri=address)
            target = resp.header("location")
            goes_out = 300 <= resp.status < 400 and (urlsplit(urljoin(resp.url, target.replace("\\", "/"))).hostname or "").endswith(evil)
            if goes_out:
                sure = bool(re.search(r"[?&#](?:code|access_token|id_token)=", target))
                return self._finding(resp.url, "redirect_uri", "high", "confirmed", "OAuth sends visitors to a foreign address (redirect_uri is not checked)",
                                     f"With {how} ({address}) the login server redirected there{', with the code or token in the address' if sure else ''}.", "A victim who clicks a link gives the attacker a login code or token, and with it the account.",
                                     "Compare redirect_uri character by character with the registered addresses.", "CWE-601", [normal.evidence("registered address"), resp.evidence(f"redirect_uri={address}")], _TAKEOVER_VECTOR)
            # No redirect before login: accepted if the page is the normal login page, while a wrong client is refused.
            same = resp.status == normal.status and similarity(clean(resp.body, address, quote(address, safe="")), clean(normal.body, original, quote(original, safe=""))) > 0.97
            differs = refused.status != normal.status or similarity(clean(refused.body), clean(normal.body)) < 0.9
            if 200 <= normal.status < 300 and same and differs and re.search(r"type=[\"']?password", normal.body, re.I):
                return self._finding(resp.url, "redirect_uri", "high", "likely", "OAuth login page accepts a foreign redirect_uri", f"With {how} ({address}) the server shows the normal login page, while a wrong client_id is refused. Log in with a test account to confirm that the code goes to the foreign address.",
                                     "A victim who logs in through a prepared link gives the attacker a login code.", "Compare redirect_uri character by character with the registered addresses.", "CWE-601", [normal.evidence("registered address"), resp.evidence(f"redirect_uri={address}")], _TAKEOVER_VECTOR)
        return None

    def _finding(self, url: str, parameter: str, severity: str, confidence: str, title: str, text: str, impact: str, fix: str, cwe: str, evidence: list | None = None, vector: str = "") -> Finding:
        return Finding(
            title=title, bug_class=self.bug_class, severity=severity, url=url.split("?")[0], parameter=parameter, confidence=confidence, description=text, impact=impact, remediation=fix, cwe=cwe,
            cvss_vector=vector, evidence=evidence or [{"notes": f"login link: {url[:300]}"}], tags=["auth", "oauth"],
        )


# --- SAML ----------------------------------------------------------------------------------

# The message is changed as text. A parser would rename prefixes, and that alone breaks a correct signature.
_ASSERTION = re.compile(r"<((?:[\w.-]+:)?)Assertion\b[^>]*>.*?</\1Assertion\s*>", re.S)
_SIGNATURE = re.compile(r"<((?:[\w.-]+:)?)Signature\b[^>]*>.*?</\1Signature\s*>", re.S)
_NAME_ID = re.compile(r"(<((?:[\w.-]+:)?)NameID\b[^>]*>)[^<]*(</\2NameID\s*>)")


def saml_variants(xml: str, other: str) -> dict[str, str]:
    """Changed copies of a valid SAML response that a correct service must refuse."""
    found = _ASSERTION.search(xml)
    if not found or not _NAME_ID.search(found.group()):
        return {}
    name = html.escape(other)

    def renamed(text: str) -> str:
        return _NAME_ID.sub(lambda m: m.group(1) + name + m.group(3), text)

    out = {"changed user name, old signature kept": renamed(xml)}
    if _SIGNATURE.search(xml):
        out["signature removed"] = renamed(_SIGNATURE.sub("", xml))
    forged = re.sub(r"(\sID=[\"'])[^\"']*", lambda m: m.group(1) + "_" + token("ombh"), renamed(_SIGNATURE.sub("", found.group())), count=1)
    out["second, unsigned assertion in front (signature wrapping)"] = xml[: found.start()] + forged + xml[found.start() :]
    out["second, unsigned assertion at the end (signature wrapping)"] = xml[: found.end()] + forged + xml[found.end() :]
    return out


@register
class SamlCheck(Check):
    name = "saml"
    bug_class = "auth.saml"
    risk = "active"
    description = "SAML single sign-on (recipe 'saml'): removed signatures, changed user names and signature wrapping, with your own captured login message"

    def run(self, ctx: ScanContext) -> list[Finding]:
        return [f for item in ctx.recipe.get("saml") or [] for f in [self._service(ctx, item)] if f]

    def _service(self, ctx: ScanContext, item: dict[str, Any]) -> Finding | None:
        url, other = full_url(ctx, item["url"]), str(item["other_user"])
        try:
            xml = base64.b64decode(item["response"]).decode("utf-8")
        except (ValueError, binascii.Error):
            ctx.log("[saml] the recipe's response is not valid base64")
            return None

        def login(text: str) -> tuple[Response, str]:
            """The answer to the login message, and the page that the new session can see."""
            resp = ctx.client.post_form(url, {"SAMLResponse": base64.b64encode(text.encode()).decode(), **(item.get("fields") or {})})
            cookies = "; ".join(c.split(";", 1)[0] for c in resp.set_cookies)
            if not cookies or resp.status >= 400 or not item.get("check"):
                return resp, resp.body
            return resp, ctx.client.get(full_url(ctx, item["check"]), headers={"Cookie": cookies}).body

        good, shown = login(xml)
        marker = str(item.get("other_marker") or other)
        if good.status == 0 or good.status >= 400 or marker in shown:
            ctx.log("[saml] the captured login message is not accepted any more, or already shows the other user")
            return None
        for how, text in saml_variants(xml, other).items():
            resp, page = login(text)
            if resp.status < 400 and marker in page:
                return Finding(
                    title=f"SAML login accepts forged messages: {how}", bug_class=self.bug_class, severity="critical", url=url, method="POST", parameter="SAMLResponse", confidence="confirmed",
                    description=f"A login message was changed to name the second test account '{other}' ({how}). The service accepted it and showed that account.", impact="Anyone with one valid login message can log in as any user, including administrators.",
                    remediation="Check the signature of exactly the assertion that is used, refuse messages with more than one assertion, and update the SAML library.", cwe="CWE-347", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
                    evidence=[good.evidence("original message"), resp.evidence(how)], tags=["auth", "saml", "account_takeover"],
                )
        return None


# --- one-time codes ---------------------------------------------------------------------------


@register
class MfaCheck(Check):
    name = "mfa"
    bug_class = "auth.mfa"
    risk = "active"
    description = "One-time codes (recipe 'mfa'): no limit on wrong codes (at most 10 tries on your own account), and pages that open before the code was entered"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings = []
        for item in ctx.recipe.get("mfa") or []:
            half = item.get("identity")
            if item.get("protected"):
                url = full_url(ctx, item["protected"])
                inside, outside = ctx.client.get(url, identity=half), ctx.client.get(url)
                marker = str(item.get("marker", ""))
                if 200 <= inside.status < 300 and (marker in inside.body if marker else outside.status in (301, 302, 303, 307, 401, 403)) and not (marker and marker in outside.body):
                    findings.append(self._finding(url, "second step", "high", "The second login step can be skipped", "A session that had only passed the password step could open a protected page.", "A stolen password is enough, although the account uses one-time codes.", "Give full rights to a session only after the code was checked, on the server, for every page.", "CWE-304", [inside.evidence("session without second step"), outside.evidence("no session")]))
            if item.get("url"):
                findings += self._limit(ctx, item, half)
        return findings

    def _limit(self, ctx: ScanContext, item: dict[str, Any], identity: str | None) -> list[Finding]:
        url, field = full_url(ctx, item["url"]), item.get("field", "code")
        count = max(5, min(int(item.get("tries", 10)), 10))
        answers = []
        for number in range(count):
            wrong = str(item.get("wrong_code") or f"{number:06d}")
            resp = ctx.client.post_json(url, {**(item.get("json") or {}), field: wrong}, identity=identity)
            answers.append(resp)
            if resp.status in (0, 423, 429, 503):
                return []
        first, last = answers[0], answers[-1]
        if _is_accepted(first, first.json) or first.status != last.status or similarity(clean(first.body), clean(last.body)) < 0.95:
            return []  # accepted, or the answer changed: the account was probably locked
        return [self._finding(url, field, "high", f"No limit on wrong one-time codes ({count} tries)", f"{count} wrong codes in a row all got the same answer. Nothing was locked or slowed down.", "A six-digit code can be guessed by a program within hours.", "Lock the login after about five wrong codes and make the code useless after that.", "CWE-307", [first.evidence("first wrong code"), last.evidence(f"wrong code number {count}")], "likely")]

    def _finding(self, url: str, parameter: str, severity: str, title: str, text: str, impact: str, fix: str, cwe: str, evidence: list, confidence: str = "confirmed") -> Finding:
        return Finding(title=title, bug_class=self.bug_class, severity=severity, url=url, method="POST" if cwe == "CWE-307" else "GET", parameter=parameter, confidence=confidence, description=text, impact=impact, remediation=fix, cwe=cwe, evidence=evidence, tags=["auth", "mfa"])


# --- session numbers ------------------------------------------------------------------------------

_SESSION_NAME = re.compile(r"sess|sid\b|^sid|auth|token|login|ticket", re.I)


def predict(values: list[str]) -> str:
    """How the next session value can be worked out from earlier ones, or an empty string."""
    if len(values) < 5 or len(set(values)) != len(values):
        return ""
    for base, kind in ((10, r"\d{1,19}"), (16, r"[0-9a-fA-F]{1,32}")):
        if all(re.fullmatch(kind, v) for v in values):
            numbers = [int(v, base) for v in values]
            steps = [b - a for a, b in zip(numbers, numbers[1:])]
            if all(0 < s <= 1000 for s in steps):
                return f"the values count upwards in small steps ({', '.join(str(s) for s in steps[:5])})"
    for name, size in (("md5", 32), ("sha1", 40), ("sha256", 64)):
        if all(re.fullmatch(rf"[0-9a-f]{{{size}}}", v) for v in values):
            wanted = set(values)
            hits = [n for n in range(100_000) if hashlib.new(name, str(n).encode(), usedforsecurity=False).hexdigest() in wanted]
            if len(hits) == len(values):
                return f"the values are {name} hashes of small numbers ({', '.join(map(str, hits[:5]))})"
    try:
        plain = [base64.b64decode(v + "=" * (-len(v) % 4), validate=True).decode("ascii") for v in values]
    except (ValueError, UnicodeDecodeError):
        return ""
    shape = {re.sub(r"\d+", "#", p) for p in plain}
    if len(shape) == 1 and all(p.isprintable() for p in plain):
        numbers = [int("".join(re.findall(r"\d", p)) or 0) for p in plain]
        steps = [b - a for a, b in zip(numbers, numbers[1:])]
        if all(0 < s <= 1000 for s in steps):
            return f"behind the base64 is plain text with a counter ({plain[0]!r}, {plain[1]!r})"
    return ""


@register
class SessionNumberCheck(Check):
    name = "predictable_session"
    bug_class = "auth.predictable_session"
    risk = "active"
    description = "Session numbers that can be guessed: asks for a few new sessions and looks for counters and hashes of small numbers"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings = []
        sources: dict[str, str] = {}
        for resp in ctx.extra.get("cookie_responses", {}).values():
            for raw in resp.set_cookies:
                name = raw.split("=", 1)[0].strip()
                if resp.method == "GET" and _SESSION_NAME.search(name):
                    sources.setdefault(name, resp.url)
        for name, url in list(sources.items())[:4]:
            values, last = [], None
            for _ in range(8):
                resp = ctx.client.get(url)
                value = next((c.split(";", 1)[0].split("=", 1)[1] for c in resp.set_cookies if c.split("=", 1)[0].strip() == name), "")
                if not value:
                    break
                values.append(value)
                last = resp
            how = predict(values)
            if how and last:
                findings.append(
                    Finding(
                        title=f"Session numbers in cookie '{name}' can be guessed", bug_class=self.bug_class, severity="high", url=url, parameter=name, confidence="confirmed",
                        description=f"{len(values)} new sessions were requested, and {how}.", impact="An attacker can calculate the session of another visitor and take it over without a password.",
                        remediation="Create session numbers with a cryptographic random generator (128 bits or more), best with the framework's own session handling.", cwe="CWE-330",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", evidence=[{"notes": f"cookie {name}: {how}"}], tags=["auth", "session", "weak-random"],
                    )
                )
        return findings


# --- encrypted values without protection against changes ---------------------------------------------

_PADDING = re.compile(r"padding is (?:invalid|incorrect)|BadPaddingException|bad (?:pkcs|decrypt|padding)|final block not properly padded|invalid padding|wrong final block length|PaddingError|error:[0-9A-F]{8}:.{0,60}bad decrypt", re.I)


def _unpack(value: str) -> tuple[bytes, Any] | None:
    """(bytes, function that writes bytes the same way) for hex, base64 and base64url values."""
    if re.fullmatch(r"(?:[0-9a-fA-F]{16}){3,}", value):
        return bytes.fromhex(value), (lambda b: b.hex().upper()) if value.isupper() else (lambda b: b.hex())
    if re.fullmatch(r"[A-Za-z0-9+/_-]{32,}={0,2}", value):
        web, padded = bool(re.search(r"[-_]", value)), value.endswith("=")
        try:
            data = base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4), validate=True)
        except (ValueError, binascii.Error):
            return None

        def pack(raw: bytes) -> str:
            text = (base64.urlsafe_b64encode if web else base64.b64encode)(raw).decode()
            return text if padded else text.rstrip("=")

        return data, pack
    return None


@register
class PaddingOracleCheck(PointCheck):
    name = "padding_oracle"
    bug_class = "crypto.padding_oracle"
    risk = "active"
    description = "Padding oracle: encrypted cookies and parameters where the server tells apart wrong padding and wrong content, so they can be decrypted without the key"

    def wants(self, ctx: ScanContext, point: Point) -> bool:
        if point.kind == "name":
            return False
        data = _unpack(point.value)
        return bool(data) and len(data[0]) >= 24 and len(data[0]) % 8 == 0 and len(set(data[0])) > len(data[0]) // 3  # type: ignore[index]

    def probe(self, ctx: ScanContext, point: Point) -> Finding | None:
        data, pack = _unpack(point.value)  # type: ignore[misc]
        base = baseline(ctx, point, fresh=True)
        if base.status == 0:
            return None

        def flipped(block: int, position: int, change: int) -> Response:
            raw = bytearray(data)
            raw[len(raw) - 2 * block + position] ^= change
            return send(ctx, point, pack(bytes(raw)))

        for block in (16, 8):
            if len(data) % block or len(data) < 3 * block and block == 16:
                continue
            broken = [flipped(block, block - 1, change) for change in (0x55, 0xAA)]
            message = next((m for r in broken if (m := _PADDING.search(r.body)) and not _PADDING.search(base.body)), None)
            if message:
                return self._finding(point, "likely", f"A changed ciphertext gives the error {message.group()!r}", [base.evidence("original value"), broken[0].evidence("last byte of the second-to-last block changed")])
            if not ctx.deep:
                continue
            # Among all 255 changes of this byte exactly one gives correct padding (two in rare cases). The rest must look alike.
            views: dict[tuple[int, str], list[int]] = {}
            for change, resp in ctx.map(lambda c: (c, flipped(block, block - 1, c)), range(1, 256)):
                views.setdefault((resp.status, clean(resp.body, pack(data))[:2000]), []).append(change)
            sizes = sorted(len(v) for v in views.values())
            if len(sizes) != 2 or sizes[0] > 2 or sizes[1] < 250:
                continue
            lucky = min(views.values(), key=len)[0]
            again = flipped(block, 0, 0x01)  # damages content, not padding: must look like the lucky one or the original
            odd, usual = min(views, key=lambda k: len(views[k])), max(views, key=lambda k: len(views[k]))
            if (again.status, clean(again.body, pack(data))[:2000]) == usual:
                continue
            return self._finding(point, "confirmed", f"Of 255 changed values {sizes[1]} got one answer (status {usual[0]}) and only {sizes[0]} got another (status {odd[0]}), exactly as many as have correct padding", [base.evidence("original value"), flipped(block, block - 1, lucky).evidence("correct padding by chance")])
        return None

    def _finding(self, point: Point, confidence: str, proof: str, evidence: list) -> Finding:
        return point_finding(
            point, title="Padding oracle", bug_class=self.bug_class, severity="high", confidence=confidence, description=proof + ". The server decrypts the value before checking whether it was changed.",
            impact="An attacker can decrypt the value byte by byte, and usually also make valid values of their own, without the key.", remediation="Use authenticated encryption (AES-GCM), or check an HMAC before decrypting. Give one general error message.",
            cwe="CWE-209", cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N", evidence=evidence, tags=["crypto", "padding-oracle"],
        )


# --- processes with several steps -----------------------------------------------------------------------


@register
class WorkflowCheck(Check):
    name = "workflow"
    bug_class = "business_logic.workflow"
    risk = "active"
    description = "Processes with several steps (recipe 'workflow'): required steps that can be skipped, requests that work twice (replay, double spend) and discounts that add up"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings = []
        for flow in ctx.recipe.get("workflow") or []:
            findings += [f for f in (self._skip(ctx, flow), self._replay(ctx, flow), self._stack(ctx, flow)) if f]
        return findings

    @staticmethod
    def _step(ctx: ScanContext, flow: dict[str, Any], step: dict[str, Any]) -> Response:
        return ctx.client.request(
            step.get("method", "POST").upper(), full_url(ctx, step["url"]), json_body=step.get("json"), form=step.get("form"), headers=step.get("headers"), identity=step.get("identity") or flow.get("identity"),
        )

    @staticmethod
    def _worked(flow: dict[str, Any], resp: Response) -> bool:
        marker = flow.get("success_marker")
        return _is_accepted(resp, resp.json) and (not marker or str(marker) in resp.body)

    def _reset(self, ctx: ScanContext, flow: dict[str, Any]) -> None:
        for step in flow.get("reset") or []:
            self._step(ctx, flow, step)

    def _skip(self, ctx: ScanContext, flow: dict[str, Any]) -> Finding | None:
        steps = flow["steps"]
        for index, step in enumerate(steps[:-1]):
            if not step.get("required"):
                continue
            self._reset(ctx, flow)
            answers = [self._step(ctx, flow, s) for i, s in enumerate(steps) if i != index]
            if not self._worked(flow, answers[-1]):
                continue
            self._reset(ctx, flow)
            whole = [self._step(ctx, flow, s) for s in steps]
            if self._worked(flow, whole[-1]):
                label = step.get("name") or step["url"]
                return self._finding(ctx, flow, steps[-1], "skipped step", "high", f"Required step can be skipped in '{flow.get('name', 'workflow')}': {label}", f"The process finished although the step '{label}' was left out.",
                                     "Attackers can finish the process without paying, confirming or being approved.", "Keep the state of the process on the server and check it in every step.", "CWE-841", [answers[-1].evidence(f"last step without '{label}'")])
        return None

    def _replay(self, ctx: ScanContext, flow: dict[str, Any]) -> Finding | None:
        if not flow.get("once"):
            return None
        self._reset(ctx, flow)
        last = [self._step(ctx, flow, s) for s in flow["steps"]][-1]
        if not self._worked(flow, last):
            return None
        again = self._step(ctx, flow, flow["steps"][-1])
        if not self._worked(flow, again):
            return None
        return self._finding(ctx, flow, flow["steps"][-1], "replay", "high", f"The same request works twice in '{flow.get('name', 'workflow')}'", "The last request was sent again without any change and succeeded a second time, although the recipe says that it may only work once.",
                             "Payments, orders or vouchers can be used more than once, also by accident when an app sends its queue again.", "Give every request a unique number (idempotency key) and refuse or repeat the first answer when it comes back.", "CWE-294", [last.evidence("first time"), again.evidence("second time")])

    def _stack(self, ctx: ScanContext, flow: dict[str, Any]) -> Finding | None:
        index = next((i for i, s in enumerate(flow["steps"]) if s.get("discount")), None)
        if index is None:
            return None
        field, steps = flow.get("total_field", "total"), flow["steps"]

        def total(times: int) -> tuple[float | None, Response]:
            self._reset(ctx, flow)
            order = steps[:index] + [steps[index]] * times + steps[index + 1 :]
            answers = [self._step(ctx, flow, s) for s in order]
            return _find_total(answers[-1].json, field), answers[-1]

        without, once, twice = total(0), total(1), total(2)
        if None in (without[0], once[0], twice[0]) or not twice[0] < once[0] < without[0]:  # type: ignore[operator]
            return None
        return self._finding(ctx, flow, steps[index], "discount stacking", "high", f"The same discount can be used twice in '{flow.get('name', 'workflow')}'", f"Total without discount: {without[0]}, once: {once[0]}, twice: {twice[0]}.", "Goods can be bought for next to nothing by repeating a voucher.",
                             "Allow each voucher once per order and calculate the total on the server.", "CWE-840", [once[1].evidence("discount once"), twice[1].evidence("discount twice")])

    def _finding(self, ctx: ScanContext, flow: dict[str, Any], step: dict[str, Any], key: str, severity: str, title: str, text: str, impact: str, fix: str, cwe: str, evidence: list) -> Finding:
        return Finding(
            title=title, bug_class=f"{self.bug_class}.{key.replace(' ', '_')}", severity=severity, url=full_url(ctx, step["url"]), method=step.get("method", "POST").upper(), parameter=key, confidence="confirmed", description=text, impact=impact, remediation=fix, cwe=cwe,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N", evidence=evidence, tags=["business_logic", "workflow"],
        )
