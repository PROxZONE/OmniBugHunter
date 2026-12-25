"""Core data models: findings, evidence, severity and CVSS 3.1 scoring."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

SENSITIVE_HEADER_RE = re.compile(
    r"(authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-session)", re.I
)
BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self.value)


def severity_from_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


# --- CVSS 3.1 base score (first.org specification) -------------------------

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(value: float) -> float:
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss31_score(vector: str) -> tuple[float, Severity]:
    """Compute the CVSS 3.1 base score from a vector string, e.g.
    CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N."""
    parts = {}
    for token in vector.replace("CVSS:3.1/", "").split("/"):
        if ":" in token:
            k, v = token.split(":", 1)
            parts[k] = v
    try:
        scope_changed = parts.get("S", "U") == "C"
        av = _AV[parts["AV"]]
        ac = _AC[parts["AC"]]
        pr = (_PR_C if scope_changed else _PR_U)[parts["PR"]]
        ui = _UI[parts["UI"]]
        c = _CIA[parts["C"]]
        i = _CIA[parts["I"]]
        a = _CIA[parts["A"]]
    except KeyError as exc:
        raise ValueError(f"invalid CVSS vector: {vector!r}") from exc

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0, Severity.INFO
    raw = min((1.08 if scope_changed else 1.0) * (impact + exploitability), 10)
    score = _roundup(raw)
    return score, severity_from_score(score)


# --- Redaction --------------------------------------------------------------

def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out = {}
    for k, v in headers.items():
        if SENSITIVE_HEADER_RE.search(k):
            out[k] = "<redacted>"
        else:
            out[k] = BEARER_RE.sub(r"\1<redacted>", str(v))
    return out


def redact_text(text: str, limit: int = 1200) -> str:
    text = BEARER_RE.sub(r"\1<redacted>", text or "")
    text = EMAIL_RE.sub("<email>", text)
    if len(text) > limit:
        return text[:limit] + f"... <truncated {len(text) - limit} chars>"
    return text


@dataclass
class Evidence:
    request: dict[str, Any] = field(default_factory=dict)
    response: dict[str, Any] = field(default_factory=dict)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


LOCAL = frozenset({"CODE", "HOST", "PACKAGE"})  # "methods" of findings in files, on this computer and in packages


@dataclass
class Finding:
    title: str
    bug_class: str
    severity: str
    url: str
    method: str = "GET"
    parameter: str = ""
    confidence: str = "confirmed"  # confirmed | likely | heuristic
    description: str = ""
    impact: str = ""
    remediation: str = ""
    cwe: str = ""
    cvss_vector: str = ""
    cvss_score: float = 0.0
    evidence: list[dict[str, Any]] = field(default_factory=list)
    source: str = "deterministic"
    tags: list[str] = field(default_factory=list)
    status: str = "new"
    ai_review: dict[str, Any] | None = None
    id: str = ""
    created_at: str = ""
    check: str = ""  # name of the check that found it

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if not self.id:
            key = f"{self.bug_class}|{self.method.upper()}|{self.url}|{self.parameter}"
            self.id = hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest()[:12]
        if self.cvss_vector and not self.cvss_score:
            try:
                self.cvss_score, sev = cvss31_score(self.cvss_vector)
                if self.severity == "info" or SEVERITY_ORDER.index(self.severity) < sev.rank:
                    self.severity = sev.value
            except ValueError:
                pass
        self.severity = Severity(self.severity).value

    @property
    def local(self) -> bool:
        """Found without a web request: in source code, on this computer or in a list of packages."""
        return self.method in LOCAL

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
