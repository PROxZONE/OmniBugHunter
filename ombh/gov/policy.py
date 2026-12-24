"""Permission gate and gentle limits for government and public-sector targets.

A public website is not an invitation to test it. Many governments run a vulnerability
disclosure policy (VDP) that allows good-faith testing under rules; testing without one can
be a crime. So a scan of a government host only starts when the scope file names the
permission that covers it, and it runs with limits that fit a typical VDP.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlparse

if TYPE_CHECKING:
    from ..scope import ScopePolicy

PROGRAM_TYPES = ("vdp", "bug_bounty", "contract", "owner")
# A written agreement or ownership can allow more than a public disclosure policy does.
PRIVATE_AGREEMENTS = ("contract", "owner")
TESTING_LEVELS = ("passive", "active", "intrusive")

ALL_CAPABILITIES = frozenset({"active", "network", "time_based", "state_change", "load", "intrusive"})
GOV_MAX_RPS = 2.0
GOV_MAX_REQUESTS = 3000
GOV_MAX_WORKERS = 2

_GOV_TLDS = ("gov", "mil", "int")
_GOV_SECOND_LEVEL = ("gov", "gob", "gouv", "gub", "govt", "gv", "mil", "gouvernement", "government")
_GO_COUNTRIES = ("jp", "kr", "th", "id", "ke", "ug", "tz", "cr")
_GOV_SUFFIXES = (
    # international and European Union
    "europa.eu", "un.org", "worldbank.org",
    # United States: federal, state and local names outside .gov
    "fed.us",
    # Canada
    "gc.ca", "canada.ca", "gouv.qc.ca", "gov.bc.ca", "gov.on.ca", "gov.ab.ca",
    # United Kingdom
    "gov.scot", "gov.wales", "nhs.uk", "police.uk", "mod.uk", "parliament.uk", "judiciary.uk",
    # Europe
    "admin.ch", "bund.de", "bundeswehr.org", "overheid.nl", "rijksoverheid.nl", "government.nl",
    "politie.nl", "regjeringen.no", "dep.no", "kommune.no", "stat.no", "service-public.fr", "elysee.fr",
    "government.se", "regeringen.se", "borger.dk", "suomi.fi", "gov.ie", "guardia.it",
    # Asia-Pacific and Latin America
    "nic.in", "lg.jp", "leg.br", "jus.br", "mp.br", "def.br", "parliament.nz",
)
_US_LOCAL = re.compile(r"(?:^|\.)(?:state|ci|co|dst|cog|lib|k12|courts)\.(?:[a-z0-9-]+\.)?[a-z]{2}\.us$")
_IT_LOCAL = re.compile(r"(?:^|\.)(?:comune|regione|provincia)\.[a-z0-9.-]+\.it$")


@dataclass(frozen=True)
class Limits:
    max_rps: float
    max_requests: int
    workers: int
    capabilities: frozenset[str]
    government: bool = False
    program_type: str = ""
    notes: tuple[str, ...] = field(default_factory=tuple)


def is_government_host(host: str) -> bool:
    """Best-effort check for government, military and intergovernmental host names."""
    name = (host or "").lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    labels = name.split(".")
    if len(labels) < 2:
        return False
    if labels[-1] in _GOV_TLDS:
        return True
    if any(name == suffix or name.endswith("." + suffix) for suffix in _GOV_SUFFIXES):
        return True
    if len(labels[-1]) == 2 and labels[-2] in _GOV_SECOND_LEVEL:
        return True
    if labels[-1] in _GO_COUNTRIES and labels[-2] == "go":
        return True
    return bool(_US_LOCAL.search(name) or _IT_LOCAL.search(name))


def _https_url(value: object) -> bool:
    parsed = urlparse(str(value or ""))
    return parsed.scheme == "https" and bool(parsed.hostname)


def program_problems(program: dict) -> list[str]:
    """What is missing from a ``program`` block before it can cover a government target."""
    problems: list[str] = []
    kind = str(program.get("type", "")).lower()
    if kind not in PROGRAM_TYPES:
        problems.append(f"program.type must be one of: {', '.join(PROGRAM_TYPES)}")
    if kind in ("vdp", "bug_bounty") and not _https_url(program.get("policy_url")):
        problems.append("program.policy_url must be the https address of the published policy you are testing under")
    if kind in PRIVATE_AGREEMENTS and not str(program.get("reference", "")).strip():
        problems.append("program.reference must name the signed agreement or the asset record that proves permission")
    level = str(program.get("testing", "active")).lower()
    if level not in TESTING_LEVELS:
        problems.append(f"program.testing must be one of: {', '.join(TESTING_LEVELS)}")
    elif level == "intrusive" and kind not in PRIVATE_AGREEMENTS:
        problems.append("program.testing 'intrusive' needs a contract or ownership; a public policy is not enough")
    return problems


def _capabilities(program: dict, government: bool) -> frozenset[str]:
    level = str(program.get("testing", "active")).lower()
    if level == "passive":
        return frozenset()
    if not government:
        return ALL_CAPABILITIES
    allowed = {"active"}
    if str(program.get("type", "")).lower() in PRIVATE_AGREEMENTS:
        if level == "intrusive":
            return ALL_CAPABILITIES
        # The ports themselves still have to be listed in the scope file.
        allowed.add("network")
        allowed |= ALL_CAPABILITIES & {str(c) for c in program.get("allow") or []}
    return frozenset(allowed)


def effective_limits(policy: "ScopePolicy") -> Limits:
    """Work out what this engagement may do, or raise ScopeViolation when permission is missing."""
    from ..scope import ScopeViolation

    program = policy.program or {}
    hosts = [urlparse(t).hostname or "" for t in policy.targets]
    gov_hosts = [h for h in hosts if is_government_host(h)]
    government = bool(gov_hosts) or program.get("government") is True
    workers = max(1, int(policy.workers or 1))
    if not government:
        return Limits(policy.max_rps, policy.max_requests, workers, _capabilities(program, False), False, str(program.get("type", "")))

    label = gov_hosts[0] if gov_hosts else "this target"
    problems = program_problems(program)
    if problems:
        raise ScopeViolation(
            f"{label} looks like a government or public-sector system. Testing it without permission can be a crime. "
            "Add a 'program' block to the scope file that names the permission you have:\n  - "
            + "\n  - ".join(problems)
            + "\nRun 'ombh programs' to find official disclosure programs, or 'ombh programs --scope NAME' for a ready scope file."
        )
    from .programs import find_by_policy_url

    entry = find_by_policy_url(str(program.get("policy_url", "")))
    if entry and not entry.authorizes_testing and str(program["type"]).lower() not in PRIVATE_AGREEMENTS:
        raise ScopeViolation(
            f"{entry.name} accepts vulnerability reports but does not give permission to test ({entry.policy_url}). "
            "Report what you noticed during normal use, or get written permission first."
        )
    kind = str(program["type"]).lower()
    if kind not in PRIVATE_AGREEMENTS:
        if entry and entry.automated_tools == "forbidden":
            raise ScopeViolation(f"the policy of {entry.name} forbids automated scanning ({entry.policy_url}). Test by hand within its rules, or get written permission first.")
        if program.get("automated_tools_allowed") is not True:
            raise ScopeViolation(
                "several government policies forbid scanners. Read the policy, and if it allows automated tools set "
                "program.automated_tools_allowed to true in the scope file."
            )
    notes = []
    max_rps, max_requests = policy.max_rps, policy.max_requests
    if kind not in PRIVATE_AGREEMENTS:
        if max_rps <= 0 or max_rps > GOV_MAX_RPS:
            max_rps = GOV_MAX_RPS
            notes.append(f"speed capped at {GOV_MAX_RPS:g} requests per second")
        if max_requests > GOV_MAX_REQUESTS:
            max_requests = GOV_MAX_REQUESTS
            notes.append(f"budget capped at {GOV_MAX_REQUESTS} requests")
        workers = min(workers, GOV_MAX_WORKERS)
    capabilities = _capabilities(program, True)
    held_back = sorted(ALL_CAPABILITIES - capabilities)
    if held_back:
        notes.append("not allowed under this program: " + ", ".join(held_back))
    return Limits(max_rps, max_requests, workers, capabilities, True, kind, tuple(notes))
