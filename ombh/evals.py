"""Evaluation harness: run the deterministic scanner against the local OmniLab fixture
and score it against evals/golden.json (precision, recall, F1, per-check latency)."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .ai.triage import triage_findings, validate_triage
from .ai.providers import ModelRouter
from .lab.app import make_jwt, make_server
from .models import SEVERITY_ORDER, Finding
from .scanner.engine import run_scan
from .scope import ScopePolicy

DEFAULT_CHECK_LATENCY_BUDGET_MS = 10_000.0
LLM_COST_LIMIT_USD = 2.0


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def load_golden(path: str | Path | None = None) -> dict[str, Any]:
    p = Path(path) if path else _repo_root() / "evals" / "golden.json"
    return json.loads(p.read_text())


def build_lab_recipe(root: Path | None = None) -> dict[str, Any]:
    root = root or _repo_root()
    recipe = json.loads((root / "evals" / "recipe.json").read_text())
    now = int(time.time())
    tokens = {
        "__JWT_ALG_NONE__": make_jwt({"sub": "alice", "role": "user"}, alg="none"),
        "__JWT_WEAK__": make_jwt({"sub": "alice", "role": "user"}, alg="HS256", secret="secret"),
        "__JWT_EXPIRED__": make_jwt({"sub": "alice", "role": "user", "exp": now - 3600}, alg="HS256", secret="secret"),
    }
    recipe["jwt"]["tokens"] = [tokens[t] for t in recipe["jwt"]["tokens"]]
    return recipe


def build_lab_policy(base_url: str) -> ScopePolicy:
    return ScopePolicy(
        engagement="omnilab-eval",
        targets=[base_url],
        authorized=True,
        authorization_note="local deliberately vulnerable lab fixture (owned test target)",
        allow_local=True,
        max_rps=100,
        max_requests=4000,
        timeout=8,
        identities={
            "alice": {"headers": {"X-Session": "token-alice"}},
            "bob": {"headers": {"X-Session": "token-bob"}},
        },
    )


def _path(url: str) -> str:
    return urlparse(url).path or "/"


def _matches(case: dict[str, Any], f: Finding) -> bool:
    if f.bug_class != case["bug_class"]:
        return False
    path = _path(f.url)
    if case.get("exact_path"):
        if path != case["url_path"]:
            return False
    elif case["url_path"] not in path:
        return False
    if case.get("param") and f.parameter != case["param"]:
        return False
    if SEVERITY_ORDER.index(f.severity) < SEVERITY_ORDER.index(case.get("min_severity", "info")):
        return False
    return True


def score(findings: list[Finding], golden: dict[str, Any]) -> dict[str, Any]:
    cases = golden["cases"]
    controls = golden.get("controls", [])
    matched_case_ids: set[str] = set()
    case_results = []
    for case in cases:
        hit = next((f for f in findings if _matches(case, f)), None)
        if hit:
            matched_case_ids.add(case["id"])
        case_results.append(
            {
                "id": case["id"],
                "check": case["check"],
                "bug_class": case["bug_class"],
                "detected": hit is not None,
                "found_severity": hit.severity if hit else None,
                "min_severity": case.get("min_severity", "info"),
                "finding_id": hit.id if hit else None,
            }
        )

    tp = sum(1 for c in case_results if c["detected"])
    fn = len(cases) - tp
    case_bug_pairs = {(c["bug_class"], c["url_path"], c.get("exact_path", False)) for c in cases}

    def belongs_to_case(f: Finding) -> bool:
        path = _path(f.url)
        for bug_class, url_path, exact in case_bug_pairs:
            if f.bug_class != bug_class:
                continue
            if (exact and path == url_path) or (not exact and url_path in path):
                return True
        return False

    fps = [f for f in findings if not belongs_to_case(f)]
    fp = len(fps)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    control_results = []
    for ctrl in controls:
        violations = [
            f
            for f in findings
            if f.bug_class.startswith(ctrl["no_bug_class_prefix"]) and ctrl["url_path"] in _path(f.url)
        ]
        control_results.append({"id": ctrl["id"], "description": ctrl.get("description", ""), "passed": not violations, "violations": [v.title for v in violations]})

    return {
        "cases_total": len(cases),
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "cases": case_results,
        "false_positive_findings": [{"title": f.title, "bug_class": f.bug_class, "url": f.url, "severity": f.severity} for f in fps],
        "controls": control_results,
        "controls_passed": all(c["passed"] for c in control_results),
    }


def run_eval(
    *,
    active: bool = True,
    checks: list[str] | None = None,
    llm_models: list[str] | None = None,
    log=lambda m: None,
    out_path: str | Path | None = None,
    check_latency_budget_ms: float | None = None,
) -> dict[str, Any]:
    server = make_server("127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        policy = build_lab_policy(base)
        recipe = build_lab_recipe()
        result = run_scan(policy, recipe=recipe, active=active, check_names=checks, log=log)
        golden = load_golden()
        per_check = result.stats.per_check
        budget = DEFAULT_CHECK_LATENCY_BUDGET_MS if check_latency_budget_ms is None else float(check_latency_budget_ms)
        over_budget = [
            {"check": name, "elapsed_ms": round(float(stat.get("elapsed_ms", 0.0)), 1)}
            for name, stat in per_check.items()
            if float(stat.get("elapsed_ms", 0.0)) > budget
        ]
        report: dict[str, Any] = {
            "target": base,
            "active": active,
            "elapsed_ms": result.stats.elapsed_ms,
            "requests_made": result.stats.requests_made,
            "findings_count": len(result.findings),
            "checks": per_check,
            "scanner": score(result.findings, golden),
            "benchmark": {
                "check_latency_budget_ms": budget,
                "checks_over_budget": over_budget,
                "checks_within_budget": not over_budget,
                "max_check_ms": round(max((float(s.get("elapsed_ms", 0.0)) for s in per_check.values()), default=0.0), 1),
                "cost_per_finding_usd": 0.0,
                "triage_schema_valid_rate": None,
            },
        }
        if llm_models:
            router = ModelRouter(llm_models, max_tokens=900, cost_limit_usd=LLM_COST_LIMIT_USD)
            t0 = time.monotonic()
            tri = triage_findings(router, result.findings, log=log, scope=policy)
            elapsed = (time.monotonic() - t0) * 1000
            valid = 0
            agree = 0
            triaged = [f for f in tri.triaged if f.ai_review]
            for f in triaged:
                valid += 1
                # ground truth: deterministic confirmed findings on the lab are true positives
                if f.ai_review["is_true_positive"] is True and f.confidence == "confirmed":
                    agree += 1
            report["llm_triage"] = {
                "models": llm_models,
                "findings_triaged": len(triaged),
                "schema_valid": valid,
                "schema_valid_rate": round(valid / len(tri.triaged), 4) if tri.triaged else 0.0,
                "agreement_with_confirmed": round(agree / len(triaged), 4) if triaged else 0.0,
                "errors": tri.errors[:10],
                "calls": tri.calls,
                "cost_usd": round(tri.cost_usd, 6),
                "latency_ms": round(elapsed, 1),
                "avg_latency_ms_per_finding": round(elapsed / max(1, len(tri.triaged)), 1),
            }
            report["benchmark"]["cost_per_finding_usd"] = round(tri.cost_usd / max(1, len(result.findings)), 6)
            report["benchmark"]["triage_schema_valid_rate"] = report["llm_triage"]["schema_valid_rate"]
        if out_path:
            Path(out_path).parent.mkdir(parents=True, exist_ok=True)
            Path(out_path).write_text(json.dumps(report, indent=2, ensure_ascii=False))
        return report
    finally:
        server.shutdown()
        server.server_close()


def format_eval_summary(report: dict[str, Any]) -> str:
    s = report["scanner"]
    lines = [
        f"Eval: target={report['target']} active={report['active']} requests={report['requests_made']} elapsed={report['elapsed_ms'] / 1000:.2f}s",
        f"Golden cases: {s['cases_total']}  TP={s['true_positives']}  FN={s['false_negatives']}  FP={s['false_positives']}",
        f"Precision={s['precision']:.3f}  Recall={s['recall']:.3f}  F1={s['f1']:.3f}  Controls passed={s['controls_passed']}",
    ]
    missed = [c for c in s["cases"] if not c["detected"]]
    if missed:
        lines.append("Missed cases: " + ", ".join(c["id"] for c in missed))
    failed_ctrl = [c for c in s["controls"] if not c["passed"]]
    if failed_ctrl:
        lines.append("Failed controls: " + "; ".join(f"{c['id']} -> {c['violations']}" for c in failed_ctrl))
    lines.append("Per check (findings / ms): " + ", ".join(f"{k}:{v['findings']}/{v['elapsed_ms']:.0f}" for k, v in report["checks"].items()))
    if "llm_triage" in report:
        t = report["llm_triage"]
        lines.append(
            f"LLM triage: models={t['models']} findings={t['findings_triaged']} schema_valid={t['schema_valid_rate']:.2f} "
            f"agreement={t['agreement_with_confirmed']:.2f} calls={t['calls']} cost=${t['cost_usd']:.4f} avg_latency={t['avg_latency_ms_per_finding']:.0f}ms/finding"
        )
    b = report.get("benchmark")
    if b:
        over = b["checks_over_budget"]
        over_txt = ", ".join(f"{c['check']}={c['elapsed_ms']:.0f}ms" for c in over) if over else "none"
        schema_txt = "n/a" if b["triage_schema_valid_rate"] is None else f"{b['triage_schema_valid_rate']:.2f}"
        lines.append(
            f"Benchmark: latency_budget={b['check_latency_budget_ms']:.0f}ms/check max={b['max_check_ms']:.0f}ms over_budget={over_txt} "
            f"cost_per_finding=${b['cost_per_finding_usd']:.6f} triage_schema_valid={schema_txt}"
        )
    return "\n".join(lines)
