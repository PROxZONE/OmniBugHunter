"""LLM triage: validate, prioritise and enrich deterministic findings with structured output."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from ..models import BEARER_RE, EMAIL_RE, SEVERITY_ORDER, SENSITIVE_HEADER_RE, Finding
from ..scope import ScopeGuard, ScopePolicy, ScopeViolation
from .prompts import load_prompt
from .providers import LLMError, LLMFormatError, ModelRouter

TRIAGE_SCHEMA_KEYS = {"is_true_positive", "confidence", "severity", "reason", "reproduction_steps", "remediation"}
VALID_CONFIDENCE = {"low", "medium", "high"}
GATE_CONFIDENCE_SCORE = {"low": 0.4, "medium": 0.7, "high": 0.95}
GATE_MIN_CONFIDENCE_SCORE = 0.7
_CWE_RE = re.compile(r"^CWE-\d+$")


@dataclass
class GateResult:
    passed: bool
    checks: dict[str, bool] = field(default_factory=dict)
    reasons: dict[str, str] = field(default_factory=dict)
    confidence_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "checks": dict(self.checks),
            "reasons": dict(self.reasons),
            "confidence_score": round(self.confidence_score, 4),
            "min_confidence_score": GATE_MIN_CONFIDENCE_SCORE,
        }


def _check_in_scope(finding: Finding, scope: Any) -> tuple[bool, str]:
    if finding.local:
        return True, ""
    if scope is None:
        return False, "no scope policy supplied to verify the finding URL"
    try:
        if isinstance(scope, ScopeGuard):
            guard = scope
        elif isinstance(scope, ScopePolicy):
            guard = ScopeGuard(scope, active=False)
        elif isinstance(scope, dict):
            known = set(ScopePolicy.__dataclass_fields__)
            guard = ScopeGuard(ScopePolicy(**{k: v for k, v in scope.items() if k in known}), active=False)
        else:
            return False, f"unsupported scope policy type: {type(scope).__name__}"
        guard.check(finding.url)
    except (ScopeViolation, ValueError, TypeError) as exc:
        return False, str(exc)
    return True, ""


def _check_headers_redacted(headers: Any) -> tuple[bool, str]:
    if not isinstance(headers, dict):
        return True, ""
    for name, value in headers.items():
        if SENSITIVE_HEADER_RE.search(str(name)) and str(value).strip().lower() not in ("<redacted>", ""):
            return False, f"sensitive header {name!r} is not redacted"
    return True, ""


def _check_evidence(finding: Finding) -> tuple[bool, str]:
    if not finding.evidence:
        return False, "no evidence captured"
    meaningful = False
    for ev in finding.evidence:
        if not isinstance(ev, dict):
            continue
        req = ev.get("request") or {}
        res = ev.get("response") or {}
        if req or res.get("status") or res.get("body"):
            meaningful = True
        for section in (req, res):
            if not isinstance(section, dict):
                continue
            ok, why = _check_headers_redacted(section.get("headers") or {})
            if not ok:
                return False, why
            for key in ("url", "body"):
                text = str(section.get(key) or "")
                if BEARER_RE.search(text):
                    return False, f"unredacted bearer token in evidence {key}"
                if EMAIL_RE.search(text):
                    return False, f"unredacted email address in evidence {key}"
        notes = str(ev.get("notes") or "")
        if BEARER_RE.search(notes) or EMAIL_RE.search(notes):
            return False, "unredacted secret in evidence notes"
    if not meaningful:
        return False, "evidence has no request or response data"
    return True, ""


def _check_reproduction(review: dict[str, Any]) -> tuple[bool, str]:
    steps = review.get("reproduction_steps")
    if not isinstance(steps, list) or not steps:
        return False, "no reproduction steps"
    if any(not str(s).strip() for s in steps):
        return False, "empty reproduction step"
    return True, ""


def _check_remediation(review: dict[str, Any]) -> tuple[bool, str]:
    if len(str(review.get("remediation") or "").strip()) < 8:
        return False, "remediation guidance missing"
    return True, ""


def _check_ai_review(review: dict[str, Any]) -> tuple[bool, bool, str, float]:
    score = GATE_CONFIDENCE_SCORE.get(str(review.get("confidence", "")), 0.0)
    if review.get("is_true_positive") is not True:
        return False, False, "AI review did not confirm a true positive", 0.0
    if score < GATE_MIN_CONFIDENCE_SCORE:
        return True, False, f"AI confidence {review.get('confidence')!r} below gate threshold {GATE_MIN_CONFIDENCE_SCORE}", score
    return True, True, "", score


def evaluate_gate(finding: Finding, scope: Any = None, review: dict[str, Any] | None = None) -> GateResult:
    """Decide whether a triaged finding may be marked confirmed.

    Every check must pass: the AI review confirms a true positive with at least medium
    confidence, the URL is inside the supplied scope policy, the CWE is a valid mapping,
    evidence exists and is redacted, reproduction steps are present and remediation is
    included. A finding that fails any check is never marked confirmed.
    """
    review = finding.ai_review if review is None else review
    review = review or {}
    true_positive, confidence_ok, tp_reason, score = _check_ai_review(review)
    results: dict[str, tuple[bool, str]] = {
        "is_true_positive": (true_positive, tp_reason if not true_positive else ""),
        "ai_confidence": (confidence_ok, tp_reason if true_positive and not confidence_ok else ""),
        "in_scope": _check_in_scope(finding, scope),
        "cwe_mapping": ((True, "") if _CWE_RE.match((finding.cwe or "").strip()) else (False, f"missing or invalid CWE mapping: {finding.cwe!r}")),
        "evidence_redacted": _check_evidence(finding),
        "reproduction_steps": _check_reproduction(review),
        "remediation": _check_remediation(review),
    }
    checks = {k: v[0] for k, v in results.items()}
    reasons = {k: v[1] for k, v in results.items() if not v[0]}
    return GateResult(passed=all(checks.values()), checks=checks, reasons=reasons, confidence_score=score)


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


def triage_finding(router: ModelRouter, finding: Finding, template=None, scope: Any = None) -> tuple[Finding, str | None]:
    messages = build_triage_messages(finding, template)
    try:
        obj, resp = router.complete_json(messages, max_tokens=2048)
    except LLMFormatError as exc:
        return finding, f"{finding.id}: invalid JSON: {exc}"
    except LLMError as exc:
        return finding, f"{finding.id}: {exc}"
    ok, reason = validate_triage(obj)
    if not ok:
        messages.append({"role": "assistant", "content": json.dumps(obj)})
        messages.append({"role": "user", "content": f"The JSON failed schema validation ({reason}). Return the corrected JSON object only."})
        try:
            obj, resp = router.complete_json(messages, max_tokens=2048)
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
    gate = evaluate_gate(finding, scope=scope)
    finding.ai_review["gate"] = gate.to_dict()
    if gate.passed:
        finding.confidence = "confirmed"
    elif finding.confidence == "confirmed":
        finding.confidence = "likely"
    if finding.severity == "info" and obj["severity"] != "info":
        finding.severity = obj["severity"]
    return finding, None


def triage_findings(
    router: ModelRouter,
    findings: list[Finding],
    log: Callable[[str], None] = lambda m: None,
    scope: Any = None,
) -> TriageResult:
    template = load_prompt("triage")
    errors: list[str] = []
    out: list[Finding] = []
    calls = 0
    for f in findings:
        # rules-based findings that are confirmed by evidence rarely need AI to confirm; still annotate all
        before = router.calls
        f2, err = triage_finding(router, f, template, scope=scope)
        calls += router.calls - before
        if err:
            errors.append(err)
            log(f"[triage] {err}")
        else:
            gate = f.ai_review["gate"]
            log(
                f"[triage] {f.bug_class} -> true_positive={f.ai_review['is_true_positive']} sev={f.ai_review['severity']} "
                f"conf={f.ai_review['confidence']} gate={'pass' if gate['passed'] else 'fail: ' + ','.join(gate['reasons'])}"
            )
        out.append(f2)
    model = f"{router.chain[0][0]}:{router.chain[0][1]}" if router.chain else ""
    return TriageResult(triaged=out, errors=errors, model=model, calls=calls, cost_usd=router.total_cost_usd)
