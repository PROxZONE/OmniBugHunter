"""LLM triage: validate, prioritise and enrich deterministic findings with structured output."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable

from ..models import SEVERITY_ORDER, Finding
from .prompts import load_prompt
from .providers import LLMError, LLMFormatError, ModelRouter

TRIAGE_SCHEMA_KEYS = {"is_true_positive", "confidence", "severity", "reason", "reproduction_steps", "remediation"}
VALID_CONFIDENCE = {"low", "medium", "high"}


@dataclass
class TriageResult:
    triaged: list[Finding]
    errors: list[str]
    model: str = ""
    calls: int = 0
    cost_usd: float = 0.0


def validate_triage(obj: dict[str, Any]) -> tuple[bool, str]:
    missing = TRIAGE_SCHEMA_KEYS - set(obj)
    if missing:
        return False, f"missing keys: {sorted(missing)}"
    if not isinstance(obj["is_true_positive"], bool):
        return False, "is_true_positive must be boolean"
    if obj["confidence"] not in VALID_CONFIDENCE:
        return False, f"confidence must be one of {sorted(VALID_CONFIDENCE)}"
    if obj["severity"] not in SEVERITY_ORDER:
        return False, f"severity must be one of {SEVERITY_ORDER}"
    if not isinstance(obj["reason"], str) or not obj["reason"].strip():
        return False, "reason must be a non-empty string"
    if not isinstance(obj["reproduction_steps"], list):
        return False, "reproduction_steps must be a list"
    if not isinstance(obj["remediation"], str):
        return False, "remediation must be a string"
    return True, ""


def build_triage_messages(finding: Finding, template=None) -> list[dict[str, Any]]:
    template = template or load_prompt("triage")
    finding_view = {
        "title": finding.title,
        "bug_class": finding.bug_class,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "url": finding.url,
        "method": finding.method,
        "parameter": finding.parameter,
        "description": finding.description,
        "impact": finding.impact,
        "remediation": finding.remediation,
        "cwe": finding.cwe,
        "evidence": finding.evidence[:3],
    }
    return [
        {"role": "system", "content": template.render()},
        {"role": "user", "content": "Finding to triage:\n" + json.dumps(finding_view, ensure_ascii=False, indent=1)[:9000]},
    ]


def triage_finding(router: ModelRouter, finding: Finding, template=None) -> tuple[Finding, str | None]:
    messages = build_triage_messages(finding, template)
    try:
        obj, resp = router.complete_json(messages, max_tokens=900)
    except LLMFormatError as exc:
        return finding, f"{finding.id}: invalid JSON: {exc}"
    except LLMError as exc:
        return finding, f"{finding.id}: {exc}"
    ok, reason = validate_triage(obj)
    if not ok:
        messages.append({"role": "assistant", "content": json.dumps(obj)})
        messages.append({"role": "user", "content": f"The JSON failed schema validation ({reason}). Return the corrected JSON object only."})
        try:
            obj, resp = router.complete_json(messages, max_tokens=900)
            ok, reason = validate_triage(obj)
        except LLMError as exc:
            return finding, f"{finding.id}: {exc}"
        if not ok:
            return finding, f"{finding.id}: schema validation failed after retry: {reason}"
    finding.ai_review = {
        "is_true_positive": obj["is_true_positive"],
        "confidence": obj["confidence"],
        "severity": obj["severity"],
        "reason": obj["reason"][:1000],
        "reproduction_steps": [str(s) for s in obj["reproduction_steps"][:10]],
        "remediation": obj["remediation"][:1000],
        "model": f"{resp.provider}:{resp.model}",
        "cost_usd": resp.cost_usd,
    }
    if finding.severity == "info" and obj["severity"] != "info":
        finding.severity = obj["severity"]
    return finding, None


def triage_findings(router: ModelRouter, findings: list[Finding], log: Callable[[str], None] = lambda m: None) -> TriageResult:
    template = load_prompt("triage")
    errors: list[str] = []
    out: list[Finding] = []
    calls = 0
    for f in findings:
        # rules-based findings that are confirmed by evidence rarely need AI to confirm; still annotate all
        before = router.calls
        f2, err = triage_finding(router, f, template)
        calls += router.calls - before
        if err:
            errors.append(err)
            log(f"[triage] {err}")
        else:
            log(f"[triage] {f.bug_class} -> true_positive={f.ai_review['is_true_positive']} sev={f.ai_review['severity']} conf={f.ai_review['confidence']}")
        out.append(f2)
    model = f"{router.chain[0][0]}:{router.chain[0][1]}" if router.chain else ""
    return TriageResult(triaged=out, errors=errors, model=model, calls=calls, cost_usd=router.total_cost_usd)
