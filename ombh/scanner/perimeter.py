"""What stands in front of the application: request filters, and internal sites that accept any host name."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..http import Response
from ..models import Finding
from ..scope import _ip_is_local, _parse_ip
from .analysis import clean, similarity, token
from .base import Check, ScanContext, register

BLOCK_STATUS = (403, 406, 409, 418, 419, 429, 493, 501, 503)
_VENDORS = {
    "Cloudflare": r"cf-ray|cloudflare", "AWS WAF": r"awselb|x-amzn-waf|x-amzn-errortype", "Akamai": r"akamaighost|x-akamai", "Imperva": r"incap_ses|x-iinfo|imperva", "F5 BIG-IP ASM": r"the requested url was rejected\. please consult|x-waf-event",
    "ModSecurity": r"mod_security|modsecurity|not acceptable!", "Sucuri": r"sucuri", "Barracuda": r"barra_counter_session", "Fortinet FortiWeb": r"fortiwafsid|fortiweb", "Azure Front Door / WAF": r"x-azure-ref",
}


def blocked(normal: Response, tried: Response) -> bool:
    """Whether a filter refused ``tried`` while the normal request works."""
    return normal.status not in BLOCK_STATUS and (tried.status in BLOCK_STATUS or tried.status == 0 and bool(tried.error))


@register
class RequestFilterCheck(Check):
    name = "request_filter"
    bug_class = "technology.request_filter"
    risk = "active"
    order = 12
    description = "Request filter (WAF) in front of the site: tells you when a clean result may only mean that the test requests were blocked"

    def run(self, ctx: ScanContext) -> list[Finding]:
        name = token("f")
        normal = ctx.client.get(f"{ctx.base_url}?{name}=hello")
        attack = ctx.client.get(f"{ctx.base_url}?{name}=%3Cscript%3Ealert(1)%3C/script%3E%27%20UNION%20SELECT%20NULL--%20../../etc/passwd")
        if normal.status == 0 or not blocked(normal, attack):
            return []
        again = ctx.client.get(f"{ctx.base_url}?{name}=hello")
        if blocked(normal, again) and again.status == 0:
            return []
        text = f"{attack.headers} {attack.body[:5000]} {normal.headers}"
        vendor = next((v for v, pattern in _VENDORS.items() if re.search(pattern, text, re.I)), "")
        ctx.extra["request_filter"] = vendor or "unknown"
        return [Finding(
            title=f"A request filter answers before the application{f' ({vendor})' if vendor else ''}", bug_class=self.bug_class, severity="info", url=ctx.base_url, parameter="filter", confidence="confirmed",
            description=f"A harmless request got status {normal.status}, one with typical attack text got {attack.status or 'no answer'}. Some of the following tests may have been stopped by the filter, so 'nothing found' does not mean 'no bug' here.",
            impact="Filters hide bugs, they do not remove them. The bug is still there for anyone who finds a way around the filter.",
            remediation="Test once more with the tester's address allowed in the filter, or against a copy of the application without the filter. Fix bugs in the code, not only in the filter.",
            evidence=[normal.evidence("harmless request"), attack.evidence("typical attack text")], tags=["waf"],
        )]


@register
class DnsRebindingCheck(Check):
    name = "dns_rebinding"
    bug_class = "misconfig.dns_rebinding"
    risk = "active"
    description = "DNS rebinding: sites on private addresses that answer to any host name, so a web page on the internet can read them through a visitor's browser"

    def run(self, ctx: ScanContext) -> list[Finding]:
        split = urlsplit(ctx.base_url)
        ip = _parse_ip(split.hostname or "")
        private = bool(ip and _ip_is_local(ip) and not ip.is_loopback) or bool(ctx.recipe.get("internal"))
        if not private or split.scheme != "http":
            return []  # with HTTPS the certificate of the real name does not fit, and the browser stops
        normal = ctx.client.get(ctx.base_url)
        foreign = ctx.client.get(ctx.base_url, headers={"Host": f"{token('rebind')}.example.com"})
        if normal.status != 200 or foreign.status != 200 or similarity(clean(normal.body), clean(foreign.body)) < 0.95:
            return []
        return [Finding(
            title="Internal site answers to any host name (DNS rebinding)", bug_class=self.bug_class, severity="medium", url=ctx.base_url, parameter="Host", confidence="confirmed",
            description="The site is on a private address, uses no encryption, and gives its normal page for a foreign host name.", impact="A web page on the internet can point its own name at this address and then read and control the internal site from the browser of an employee.",
            remediation="Refuse requests whose Host header is not on a fixed list, use HTTPS, and ask for a login.", cwe="CWE-350", cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N", evidence=[normal.evidence("own name"), foreign.evidence("foreign host name")], tags=["dns-rebinding"],
        )]
