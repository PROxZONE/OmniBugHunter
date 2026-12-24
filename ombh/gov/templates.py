"""Ready-made scope files. Nothing is pre-approved: ``authorized`` stays false until a person changes it."""

from __future__ import annotations

from typing import Any

from .policy import GOV_MAX_REQUESTS, GOV_MAX_RPS
from .programs import Program

KINDS = ("owner", "contract")


def program_scope(program: Program) -> dict[str, Any]:
    """A gentle scope file for one official disclosure program."""
    return {
        "_read_first": [
            f"1. Read the policy: {program.policy_url}",
            "2. Put full addresses that the policy names into 'targets'.",
            "3. Only if the policy allows automated tools, set program.automated_tools_allowed to true.",
            "4. Set 'authorized' to true and say in 'authorization_note' which policy you follow.",
        ],
        "_scope_in_policy": program.scope,
        "_rules": list(program.rules),
        "engagement": program.id,
        "targets": [],
        "authorized": False,
        "authorization_note": "",
        "contact": "",
        "max_rps": GOV_MAX_RPS / 2,
        "max_requests": GOV_MAX_REQUESTS // 2,
        "program": {
            "type": "bug_bounty" if program.reward == "paid" else "vdp",
            "name": program.name,
            "policy_url": program.policy_url,
            "report_to": program.report_to,
            "testing": "active",
            "automated_tools_allowed": False,
        },
    }


def own_system_scope(kind: str = "owner", engagement: str = "own-system-test") -> dict[str, Any]:
    """Full-depth testing of systems you run (owner) or were hired to test (contract)."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of: {', '.join(KINDS)}")
    proof = "asset record, system owner and approval date" if kind == "owner" else "number and date of the signed agreement"
    return {
        "_read_first": [
            "1. List the full addresses of the systems in 'targets', for example https://portal.agency.example",
            f"2. Put the proof of permission into program.reference: {proof}.",
            "3. Agree a test window and tell the operations team before you start.",
            "4. Set 'authorized' to true. Add --intrusive on the command line only on a test copy or in an agreed window.",
        ],
        "engagement": engagement,
        "targets": [],
        "authorized": False,
        "authorization_note": "",
        "contact": "",
        "exclude": ["/logout", "/delete"],
        "max_rps": 10,
        "max_requests": 50000,
        "workers": 4,
        "allow_local": False,
        "_allow_local": "Set to true for internal networks (10.x, 172.16.x, 192.168.x) and localhost.",
        "ports": "common",
        "window": {"_example": {"not_before": "2030-01-10T20:00:00+00:00", "not_after": "2030-01-12T04:00:00+00:00", "hours": "20-04"}},
        "program": {"type": kind, "government": True, "reference": "", "testing": "active", "allow": ["time_based", "state_change"]},
        "identities": {
            "alice": {"username": "test-user-1", "headers": {"Cookie": "session=..."}},
            "bob": {"username": "test-user-2", "headers": {"Cookie": "session=..."}},
        },
    }
