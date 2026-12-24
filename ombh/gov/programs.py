"""Catalog of official government vulnerability-disclosure programs."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

CATALOG_PATH = Path(__file__).with_name("programs.json")


@dataclass(frozen=True)
class Program:
    id: str
    name: str
    country: str
    policy_url: str
    # True only when the published policy itself permits good-faith testing.
    authorizes_testing: bool
    scope: str
    report_to: str
    summary: str
    # What the policy says about scanners: forbidden, restricted (only gentle use) or not_stated.
    automated_tools: str = "not_stated"
    rules: tuple[str, ...] = field(default_factory=tuple)
    reward: str = ""
    scope_domains: tuple[str, ...] = field(default_factory=tuple)
    verified: str = ""
    source: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@lru_cache(maxsize=1)
def _catalog() -> dict:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def how_checked() -> str:
    return _catalog().get("how_checked", "")


@lru_cache(maxsize=1)
def load_programs() -> tuple[Program, ...]:
    data = _catalog()
    known = set(Program.__dataclass_fields__)
    out = []
    for item in data["programs"]:
        fields = {k: tuple(v) if isinstance(v, list) else v for k, v in item.items() if k in known}
        out.append(Program(**fields))
    return tuple(out)


def _normal(url: str) -> str:
    parsed = urlparse(url.strip().lower())
    host = (parsed.hostname or "").removeprefix("www.")
    return f"{host}{parsed.path.rstrip('/')}"


def find_by_policy_url(url: str) -> Program | None:
    if not url:
        return None
    wanted = _normal(url)
    return next((p for p in load_programs() if _normal(p.policy_url) == wanted), None)


def find_program(program_id: str) -> Program | None:
    wanted = program_id.strip().lower()
    return next((p for p in load_programs() if p.id == wanted), None)


def search_programs(text: str = "", country: str = "", testing_only: bool = False) -> list[Program]:
    needle, where = text.strip().lower(), country.strip().lower()
    hits = []
    for program in load_programs():
        haystack = " ".join([program.id, program.name, program.country, program.scope, program.summary, " ".join(program.scope_domains)]).lower()
        if needle and needle not in haystack:
            continue
        if where and where not in program.country.lower():
            continue
        if testing_only and not program.authorizes_testing:
            continue
        hits.append(program)
    return hits
