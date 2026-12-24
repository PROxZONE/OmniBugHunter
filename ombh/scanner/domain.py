"""Domain checks: mail forgery protection, DNS safety, dangling names and the security contact.

DNS questions go to the resolver of this computer. Only a zone transfer asks the domain's own name servers,
and it needs the ``active`` switch.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .. import dnsclient
from ..models import Finding
from .base import Check, ScanContext, register

# Second-level names under which organisations register their own domain.
_SHARED = re.compile(r"^(?:co|com|net|org|edu|ac|gov|gob|gouv|gub|govt|gv|mil|go|or|ne|nic|res|sch|k12|state|city|county|ci|co-op|police|nhs)$")


def organisation_domain(host: str) -> str:
    """example.gov.uk for www.example.gov.uk, example.com for a.b.example.com."""
    labels = host.lower().rstrip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    keep = 3 if len(labels[-1]) == 2 and _SHARED.match(labels[-2]) else 2
    return ".".join(labels[-keep:])


def _is_name(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        return "." in host and not host.endswith((".localhost", ".local", ".internal", ".test", ".invalid", ".lan"))


def _finding(domain: str, key: str, title: str, severity: str, text: str, impact: str, fix: str, cwe: str, evidence: str = "", bug_class: str = "misconfig.email") -> Finding:
    return Finding(title=title, bug_class=bug_class, severity=severity, url=f"dns://{domain}", method="DNS", parameter=key, confidence="confirmed", description=text, impact=impact, remediation=fix, cwe=cwe, evidence=[{"notes": evidence or text}], tags=["dns"])


@register
class DomainCheck(Check):
    name = "domain"
    bug_class = "misconfig.email"
    risk = "safe"
    order = 30
    description = "Mail forgery protection (SPF, DMARC, MTA-STS), DNSSEC, CAA, and name servers that give away the whole zone"

    ask = staticmethod(dnsclient.query)
    transfer = staticmethod(dnsclient.zone_transfer)

    def run(self, ctx: ScanContext) -> list[Finding]:
        host = urlsplit(ctx.base_url).hostname or ""
        if not _is_name(host):
            return []
        domain = organisation_domain(host)
        probe = self.ask(domain, "SOA")
        if probe.code != 0:
            return []
        findings = self._mail(domain) + self._dns(domain)
        if ctx.active:
            findings += self._zone(domain)
        return findings

    def _mail(self, domain: str) -> list[Finding]:
        spoof = "Criminals can send mail that looks like it comes from your address, which is the usual start of fraud and phishing."
        findings = []
        text = self.ask(domain, "TXT")
        if text.code != 0:
            return []
        receives = [m for m in self.ask(domain, "MX").values("MX") if not m.endswith(" ")]
        spf = [t for t in text.values("TXT") if t.lower().startswith("v=spf1")]
        dmarc = [t for t in self.ask(f"_dmarc.{domain}", "TXT").values("TXT") if t.lower().replace(" ", "").startswith("v=dmarc1")]
        if not spf:
            findings.append(_finding(domain, "spf", "No SPF record: anyone can send mail as this domain", "medium", f"{domain} has no SPF record.", spoof, "Publish an SPF record, for example 'v=spf1 -all' when the domain sends no mail.", "CWE-290"))
        elif len(spf) > 1:
            findings.append(_finding(domain, "spf", "Several SPF records make the check fail", "medium", f"{domain} publishes {len(spf)} SPF records; receivers must treat that as an error.", spoof, "Keep exactly one SPF record.", "CWE-290", " | ".join(spf)))
        elif re.search(r"(?:^|\s)\+?all\b", spf[0]):
            findings.append(_finding(domain, "spf", "SPF record allows every sender (+all)", "high", f"The SPF record ends in '+all': {spf[0]}", spoof, "End the record with '-all' or '~all'.", "CWE-290"))
        elif spf[0].split()[-1].lower() == "?all":
            findings.append(_finding(domain, "spf", "SPF record gives no protection (?all)", "low", f"The SPF record is neutral: {spf[0]}", spoof, "End the record with '-all' or '~all'.", "CWE-290"))
        if not dmarc:
            findings.append(_finding(domain, "dmarc", "No DMARC record: forged mail is not stopped", "medium", f"_dmarc.{domain} has no DMARC record.", spoof, "Publish 'v=DMARC1; p=none; rua=mailto:...' first, read the reports, then move to p=reject.", "CWE-290"))
        else:
            policy = re.search(r"\bp\s*=\s*(\w+)", dmarc[0], re.I)
            percent = re.search(r"\bpct\s*=\s*(\d+)", dmarc[0], re.I)
            if not policy or policy.group(1).lower() == "none":
                findings.append(_finding(domain, "dmarc", "DMARC only watches (p=none): forged mail is still delivered", "low", f"The DMARC record does not ask receivers to block forged mail: {dmarc[0]}", spoof, "Move to p=quarantine and then p=reject.", "CWE-290"))
            elif percent and int(percent.group(1)) < 100:
                findings.append(_finding(domain, "dmarc", f"DMARC covers only {percent.group(1)}% of mail", "low", dmarc[0], spoof, "Remove pct or set it to 100.", "CWE-290"))
        if receives and not self.ask(f"_mta-sts.{domain}", "TXT").values("TXT"):
            findings.append(_finding(domain, "mta-sts", "Mail transport can be downgraded (no MTA-STS)", "info", f"{domain} receives mail but publishes no MTA-STS policy.", "Mail in transit can be read by somebody on the network path.", "Publish an MTA-STS policy and TLS reporting.", "CWE-319"))
        return findings

    def _dns(self, domain: str) -> list[Finding]:
        findings = []
        if not self.ask(domain, "DS").values("DS") and not self.ask(domain, "DNSKEY").values("DNSKEY"):
            findings.append(_finding(domain, "dnssec", "Domain is not signed (no DNSSEC)", "info", f"{domain} has no DNSSEC keys.", "Forged DNS answers cannot be recognised. Many governments require DNSSEC.", "Sign the zone and register the DS record.", "CWE-345", bug_class="misconfig.dns"))
        if not self.ask(domain, "CAA").values("CAA"):
            findings.append(_finding(domain, "caa", "No CAA record: every certificate authority may issue certificates", "info", f"{domain} has no CAA record.", "A certificate issued by mistake is more likely.", "Publish CAA records for the certificate authorities you use.", "CWE-295", bug_class="misconfig.dns"))
        return findings

    def _zone(self, domain: str) -> list[Finding]:
        for server in self.ask(domain, "NS").values("NS")[:4]:
            try:
                address = socket.gethostbyname(server)
            except OSError:
                continue
            records = self.transfer(domain, address)
            if records:
                sample = "; ".join(f"{n} {k} {v}" for n, k, v in records[:8])
                return [_finding(domain, "axfr", "Name server gives away all DNS names", "high", f"{server} answered a zone transfer with {len(records)} records, for example: {sample}", "The full list of internal names shows attackers where to look.", "Allow zone transfers only to your own secondary servers.", "CWE-200", bug_class="misconfig.dns")]
        return []


# Name ending -> (service, text on its page when nobody owns the name). Empty text: a missing DNS name is the proof.
TAKEOVER = (
    ("github.io", "GitHub Pages", "There isn't a GitHub Pages site here"), ("herokuapp.com", "Heroku", "no-such-app|No such app"), ("herokudns.com", "Heroku", "no-such-app|No such app"),
    ("s3.amazonaws.com", "Amazon S3", "NoSuchBucket"), ("s3-website", "Amazon S3", "NoSuchBucket"), ("azurewebsites.net", "Azure App Service", ""), ("cloudapp.net", "Azure", ""),
    ("cloudapp.azure.com", "Azure", ""), ("trafficmanager.net", "Azure Traffic Manager", ""), ("blob.core.windows.net", "Azure Storage", ""), ("azureedge.net", "Azure CDN", ""),
    ("azure-api.net", "Azure API", ""), ("elasticbeanstalk.com", "AWS Elastic Beanstalk", ""), ("ghost.io", "Ghost", "Site unavailable"), ("surge.sh", "Surge", "project not found"),
    ("bitbucket.io", "Bitbucket", "Repository not found"), ("pantheonsite.io", "Pantheon", "404 error unknown site"), ("readthedocs.io", "Read the Docs", "unknown to Read the Docs"),
    ("helpscoutdocs.com", "Help Scout", "No settings were found for this company"), ("wordpress.com", "WordPress.com", "Do you want to register"), ("netlify.app", "Netlify", "Not Found - Request ID"),
)


@register
class TakeoverCheck(Check):
    name = "takeover"
    bug_class = "dns.subdomain_takeover"
    risk = "safe"
    order = 30
    description = "Dangling names: a DNS name of the target or of a server it links to that points at a cloud service nobody owns any more"

    ask = staticmethod(dnsclient.query)

    def run(self, ctx: ScanContext) -> list[Finding]:
        base = urlsplit(ctx.base_url).hostname or ""
        if not _is_name(base):
            return []
        domain = organisation_domain(base)
        hosts = {base} | {urlsplit(u).hostname or "" for u in ctx.discovery.external}
        names = sorted(h for h in hosts if _is_name(h) and (h == domain or h.endswith("." + domain)))
        return [f for f in ctx.map(lambda h: self._probe(ctx, h, base), names[:50]) if f]

    def _probe(self, ctx: ScanContext, host: str, base: str) -> Finding | None:
        answer = self.ask(host, "A")
        chain = answer.values("CNAME") or self.ask(host, "CNAME").values("CNAME")
        target = chain[-1].lower().rstrip(".") if chain else ""
        for ending, service, text in TAKEOVER:
            if not (target.endswith(ending) or (ending == "s3-website" and ending in target)):
                continue
            if not text:
                proof = "that name no longer exists" if self.ask(target, "A").code == dnsclient.NXDOMAIN else ""
            else:
                body = next((r.body for r in ctx.discovery.responses if urlsplit(r.url).hostname == host), "") if host == base else ""
                proof = f"the service answers: {text.split('|')[0]!r}" if body and re.search(text, body) else ""
            if proof:
                return Finding(
                    title=f"{host} can be taken over ({service})", bug_class=self.bug_class, severity="high", url=f"dns://{host}", method="DNS", parameter=target, confidence="likely",
                    description=f"{host} points to {target}, but {proof}. Whoever registers that name at {service} controls the content of {host}. It was not registered by the scanner.",
                    impact="An attacker can publish a convincing page under your own name, read cookies of the parent domain and get certificates for it.",
                    remediation="Delete the DNS record, or claim the name at the service again.", cwe="CWE-350", evidence=[{"notes": f"{host} CNAME {target}"}], tags=["dns", "takeover"],
                )
        return None


@register
class SecurityContactCheck(Check):
    name = "security_txt"
    bug_class = "process.security_contact"
    risk = "safe"
    order = 30
    description = "security.txt (RFC 9116): whether people who find a bug can reach the security team, and whether the file has expired"

    def run(self, ctx: ScanContext) -> list[Finding]:
        origin = ctx.client.origin(ctx.base_url)
        for path in ("/.well-known/security.txt", "/security.txt"):
            resp = ctx.client.get(origin + path, follow_redirects=True)
            if resp.ok and re.search(r"(?mi)^contact:\s*\S+", resp.body):
                expires = re.search(r"(?mi)^expires:\s*(\S+)", resp.body)
                try:
                    old = expires and datetime.fromisoformat(expires.group(1).replace("Z", "+00:00")) < datetime.now(timezone.utc)
                except (ValueError, TypeError):
                    old = False
                return [self._finding(resp.url, "security.txt has expired", f"The file says it is valid until {expires.group(1)}.", "Renew the Expires date.")] if old and expires else []
        if ctx.guard.policy.allow_local and not _is_name(urlsplit(origin).hostname or ""):
            return []  # internal systems do not need a public contact
        return [self._finding(origin + "/.well-known/security.txt", "No security contact (security.txt)", "The site does not say where to report a security problem.", "Publish /.well-known/security.txt with Contact, Policy and Expires lines (RFC 9116).")]

    def _finding(self, url: str, title: str, text: str, fix: str) -> Finding:
        return Finding(title=title, bug_class=self.bug_class, severity="info", url=url, confidence="confirmed", description=text, impact="People who find a bug may not know whom to tell.", remediation=fix, cwe="CWE-1059", evidence=[{"notes": text}], tags=["policy"])
