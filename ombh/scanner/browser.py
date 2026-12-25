"""Browser-side weaknesses that are visible in the site's own scripts: prototype pollution, unchecked messages and DOM clobbering.

The scripts are read, not run. Server-side prototype pollution is the one test that sends something; it
changes how a Node.js server indents JSON and puts it back afterwards, and needs --intrusive.
"""

from __future__ import annotations

import json
import re

from ..http import Response
from ..models import Finding
from .base import Check, ScanContext, register
from .client_side import _SANITISED, _SINK, _SOURCE, scripts
from .insertion import may_probe
from .scan_utils import collect_targets

_LIBRARY = re.compile(r"(?:^|[/._-])(?:jquery|lodash|underscore|react|vue|angular|bootstrap|moment|d3|three|polyfill|vendors?|chunk|webpack|core-js|zone)[\w.-]*\.js", re.I)


def blocks(code: str, opening: int, limit: int = 20_000) -> str:
    """The text from the ``{`` at ``opening`` up to its partner. Text and comments are skipped."""
    depth, i, quote = 0, opening, ""
    end = min(len(code), opening + limit)
    while i < end:
        char = code[i]
        if quote:
            if char == "\\":
                i += 1
            elif char == quote:
                quote = ""
        elif char in "\"'`":
            quote = char
        elif code.startswith("//", i):
            i = code.find("\n", i)
            if i < 0:
                break
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return code[opening : i + 1]
        i += 1
    return code[opening:end]


def functions(code: str) -> list[tuple[str, str, str]]:
    """(name, parameters, body) of every function that has a name."""
    out = []
    pattern = re.compile(r"(?:function\s+([\w$]+)\s*\(([^()]*)\)|(?:const|let|var)?\s*([\w$.]+)\s*[=:]\s*(?:async\s+)?(?:function\s*[\w$]*\s*\(([^()]*)\)|\(([^()]*)\)\s*=>|([\w$]+)\s*=>))\s*\{")
    for match in pattern.finditer(code[:600_000]):
        name = match.group(1) or match.group(3)
        parameters = next((g for g in (match.group(2), match.group(4), match.group(5), match.group(6)) if g is not None), "")
        out.append((name, parameters, blocks(code, match.end() - 1)))
    return out


_GUARD = re.compile(r"__proto__|hasOwn|prototype[\"']|Object\.create\(null\)|new Map\b|isPrototypeOf|constructor[\"']")


def unsafe_merges(code: str) -> list[tuple[str, str]]:
    """(function name, line) of deep merges and path setters that copy any key, also ``__proto__``."""
    out = []
    for name, parameters, body in functions(code):
        if _GUARD.search(body) or not parameters:
            continue
        short = name.rsplit(".", 1)[-1]
        loop = re.search(r"for\s*\(\s*(?:var|let|const)?\s*([\w$]+)\s+(?:in|of)\s+", body)
        recursive = re.search(rf"(?<![\w$]){re.escape(short)}\s*\(\s*[\w$]+\s*\[\s*([\w$]+)\s*\]", body)
        if loop and recursive and recursive.group(1) == loop.group(1):
            key = re.escape(loop.group(1))
            copy = re.search(rf"[\w$]+\s*\[\s*{key}\s*\]\s*=(?!=)[^;\n]*", body)
            if copy:
                out.append((name, copy.group().strip()))
                continue
        # obj = obj[part]; obj[last] = value   with the path split from a text
        walk = re.search(r"([\w$]+)\s*=\s*\1\s*\[\s*[^\]]+\]", body)
        if walk and ".split(" in body and re.search(rf"{re.escape(walk.group(1))}\s*\[[^\]]+\]\s*=(?!=)", body):
            out.append((name, walk.group().strip()))
    return out


def _finding(check: Check, url: str, key: str, severity: str, title: str, text: str, impact: str, fix: str, cwe: str, tags: list[str], confidence: str = "heuristic") -> Finding:
    return Finding(
        title=title, bug_class=check.bug_class, severity=severity, url=url, parameter=key[:120], confidence=confidence, description=text, impact=impact, remediation=fix, cwe=cwe, evidence=[{"notes": text[:600]}], tags=["browser", *tags],
    )


@register
class PrototypePollutionCheck(Check):
    name = "prototype_pollution"
    bug_class = "client.prototype_pollution"
    risk = "safe"
    order = 41
    description = "Prototype pollution in the site's scripts: deep merges and path setters that accept the key __proto__ (code reading, no browser)"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: dict[str, Finding] = {}
        for url, code in scripts(ctx):
            if _LIBRARY.search(url.rsplit("/", 1)[-1]):
                continue  # known libraries are compared by version in vulnerable_js
            merges = unsafe_merges(code)
            for name, line in merges:
                calls = re.finditer(rf"(?<![\w$.]){re.escape(name)}\s*\(([^;]{{0,300}})", re.sub(rf"function\s+{re.escape(name)}\s*\(", "", code))
                outside = any(re.search(_SOURCE + r"|JSON\.parse\s*\(", call.group(1)) for call in calls)
                findings.setdefault(f"{name}|{line}", _finding(
                    self, url, name, "medium" if outside else "low", f"Prototype pollution: {name}() copies any key" + (" from input the visitor controls" if outside else ""),
                    f"The function {name} writes to an object with keys it did not check ({line}). The key __proto__ then changes every object on the page.", "An attacker can turn off checks or, together with other code on the page, run JavaScript.",
                    "Skip the keys __proto__, constructor and prototype, or use Map or Object.create(null).", "CWE-1321", ["prototype-pollution"], "likely" if outside else "heuristic",
                ))
        return list(findings.values())[:20]


@register
class PostMessageCheck(Check):
    name = "post_message"
    bug_class = "client.post_message"
    risk = "safe"
    order = 42
    description = "Window messages (postMessage): receivers that never check who sent a message, and private values sent to any window"

    _LISTENER = re.compile(r"addEventListener\s*\(\s*[\"']message[\"']\s*,\s*(?:async\s+)?(?:function\s*[\w$]*\s*\(\s*([\w$]+)[^)]*\)\s*(\{)|\(?\s*([\w$]+)\s*\)?\s*=>\s*(\{?)|([\w$.]+))|\bonmessage\s*=\s*(?:async\s+)?(?:function\s*[\w$]*\s*\(\s*([\w$]+)[^)]*\)\s*(\{)|\(?\s*([\w$]+)\s*\)?\s*=>\s*(\{))")
    _SENDER = re.compile(r"\.postMessage\s*\(([^;]{1,400}?),\s*[\"']\*[\"']\s*[,)]")
    _PRIVATE = re.compile(r"token|jwt|session|password|secret|api_?key|credential|auth", re.I)

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: dict[str, Finding] = {}
        for url, code in scripts(ctx):
            if _LIBRARY.search(url.rsplit("/", 1)[-1]) or "essage" not in code:
                continue
            named = {name: body for name, _, body in functions(code)}
            for match in self._LISTENER.finditer(code):
                variable = next((g for g in (match.group(1), match.group(3), match.group(6), match.group(8)) if g), "")
                if match.group(5):
                    body = named.get(match.group(5), "")
                elif code[match.end() - 1] == "{":
                    body = blocks(code, match.end() - 1)
                else:
                    body = code[match.end() : match.end() + 300].split("\n")[0]
                if "worker" in code[max(0, match.start() - 60) : match.start()].lower() or not body or ".origin" in body or re.search(r"\borigin\b|\.source\s*[!=]==?", body):
                    continue
                data = re.search(rf"(?<![\w$]){re.escape(variable)}\.data\b", body) if variable else re.search(r"\.data\b", body)
                if not data:
                    continue
                sink = next((s for s in _SINK.finditer(body) if not _SANITISED.search(body[s.start() : s.start() + 200])), None)
                line = body[max(0, data.start() - 60) : data.end() + 120].strip().replace("\n", " ")
                findings.setdefault("listen|" + re.sub(r"\s+", "", line)[:100], _finding(
                    self, url, "message listener", "medium" if sink else "low", "Page accepts messages from any website" + (" and uses them in a dangerous call" if sink else ""),
                    f"The message handler uses the content without checking event.origin: {line}", "Any website that opens or embeds this page can control it" + (", up to running JavaScript in the visitor's session." if sink else "."),
                    "Compare event.origin with a fixed list before using event.data.", "CWE-346", ["postmessage"], "likely" if sink else "heuristic",
                ))
            for match in self._SENDER.finditer(code):
                if self._PRIVATE.search(match.group(1)):
                    text = match.group().strip()[:200]
                    findings.setdefault("send|" + text[:100], _finding(
                        self, url, "postMessage *", "medium", "Private value is sent to any window that listens", f"postMessage is called with the target '*': {text}", "A website that opened or embeds this page receives the value.",
                        "Name the exact address of the receiver instead of '*'.", "CWE-201", ["postmessage"], "likely",
                    ))
        return list(findings.values())[:20]


@register
class DomClobberingCheck(Check):
    name = "dom_clobbering"
    bug_class = "client.dom_clobbering"
    risk = "safe"
    order = 43
    description = "DOM clobbering: global settings with a fallback (window.x || ...) that plain HTML with a matching id can replace, used for script addresses or HTML"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: dict[str, Finding] = {}
        for url, code in scripts(ctx):
            if _LIBRARY.search(url.rsplit("/", 1)[-1]):
                continue
            for match in re.finditer(r"(?:(?:var|let|const)\s+)?([\w$]+)\s*=\s*(?:window|document|self|globalThis)\.([\w$]+)\s*\|\|\s*[\{\[\"'(]", code[:600_000]):
                variable, name = match.group(1), match.group(2)
                rest = code[match.end() : match.end() + 20_000]
                used = re.search(rf"(?:\.src|\.href|\.innerHTML|\.outerHTML|\.srcdoc)\s*=(?!=)\s*[^;\n]*(?<![\w$.]){re.escape(variable)}(?![\w$])[^;\n]*|\beval\s*\(\s*{re.escape(variable)}\b[^;\n]*|\bimport\s*\(\s*{re.escape(variable)}\b[^;\n]*", rest)
                if not used or _SANITISED.search(used.group()):
                    continue
                # The name is only free for HTML when no script of the page always sets it.
                if re.search(rf"(?:window|self|globalThis)\.{re.escape(name)}\s*=(?!=)\s*[^|=]*;", code[: match.start()]):
                    continue
                findings.setdefault(name, _finding(
                    self, url, name, "low", f"HTML can replace the global setting '{name}' (DOM clobbering)", f"The script reads window.{name} with a fallback and uses it here: {used.group().strip()[:200]}. An element with id=\"{name}\" takes its place.",
                    "Where users may post simple HTML (comments, profiles), an attacker can load a foreign script even if <script> tags are removed.", "Read settings from a constant or a JSON block, and check with typeof that they are not elements.", "CWE-79", ["dom-clobbering"],
                ))
        return list(findings.values())[:15]


@register
class ServerPollutionCheck(Check):
    name = "server_prototype_pollution"
    bug_class = "injection.prototype_pollution"
    risk = "intrusive"
    needs = ("state_change",)
    order = 88
    description = "Prototype pollution inside a Node.js server: changes the indentation of JSON answers through __proto__ and sets it back. Affects every visitor for a moment"

    @staticmethod
    def _spaced(resp: Response) -> bool:
        return resp.json is not None and bool(re.match(r"\s*[\[{]\r?\n {7}\S", resp.body))

    def run(self, ctx: ScanContext) -> list[Finding]:
        watch = next((r for r in ctx.discovery.responses if r.method == "GET" and isinstance(r.json, dict) and r.json and not self._spaced(r)), None)
        targets = [ep for ep in collect_targets(ctx) if ep.method in ("POST", "PUT", "PATCH") and isinstance(ep.json, dict) and may_probe(ctx, ep)]
        findings = []
        for ep in targets[:20]:
            def put(value: object, shape: str) -> Response:
                extra = {"__proto__": {"json spaces": value}} if shape == "__proto__" else {"constructor": {"prototype": {"json spaces": value}}}
                body = json.loads(json.dumps(ep.json))
                body.update(extra)
                return ctx.client.request(ep.method, ep.url, json_body=body, headers=ep.headers or None, cookies=ep.cookies or None, identity=ep.identity or None)

            for shape in ("__proto__", "constructor"):
                own = put(7, shape)
                seen = ctx.client.get(watch.url) if watch else own
                hit = seen if self._spaced(seen) else own if self._spaced(own) else None
                put(0, shape)  # always put it back, also when nothing was seen
                if not hit:
                    continue
                after = ctx.client.get(watch.url) if watch else put(0, shape)
                if self._spaced(after):
                    continue  # the page is always written like this
                findings.append(Finding(
                    title="Prototype pollution on the server", bug_class=self.bug_class, severity="high", url=ep.url, method=ep.method, parameter=shape, confidence="confirmed",
                    description=f"The key {shape} in the JSON body changed how the whole server writes JSON: answers were indented with seven spaces, and normal again after setting it back.",
                    impact="An attacker can change the behaviour of the whole program: get admin rights, stop it, or in some setups run code.", remediation="Refuse the keys __proto__, constructor and prototype, use Object.create(null) or Map, and update merge libraries.",
                    cwe="CWE-1321", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", evidence=[own.evidence("json spaces = 7"), hit.evidence("changed answer"), after.evidence("after setting it back")], tags=["prototype-pollution", "nodejs"],
                ))
                break
        return findings
