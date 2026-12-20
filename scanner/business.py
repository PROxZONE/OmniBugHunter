"""Business-logic testing: price tampering, quantity tampering, currency swap,
parameter pollution and race conditions on multi-step flows defined in the engagement recipe."""

from __future__ import annotations

import concurrent.futures
import copy
import json
import threading
from dataclasses import dataclass, field
from typing import Any

from ..models import Finding
from .base import Check, ScanContext, register

PRICE_VARIANTS: list[tuple[str, Any]] = [
    ("zero price", 0),
    ("negative price", -1),
    ("one-cent price", 0.01),
    ("tiny price", 0.001),
    ("large negative price", -100000),
]
QTY_VARIANTS: list[tuple[str, Any]] = [
    ("zero quantity", 0),
    ("negative quantity", -1),
    ("large negative quantity", -100),
    ("unbounded quantity", 1_000_000_000),
    ("fractional quantity", 0.5),
]
DISCOUNT_FIELD_HINTS = ("discount", "coupon", "promo", "voucher", "credit")
CURRENCY_FIELD_HINTS = ("currency", "cur", "ccy")


# --- dictionary helpers -----------------------------------------------------

def _walk(obj: Any, path: tuple = ()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield path + (k,), k, v
            yield from _walk(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield path + (i,), i, v
            yield from _walk(v, path + (i,))


def _get_path(obj: Any, path: tuple) -> Any:
    cur = obj
    for key in path:
        cur = cur[key]
    return cur


def _set_path(obj: Any, path: tuple, value: Any) -> None:
    cur = obj
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = value


def _find_fields(payload: Any, names: list[str]) -> list[tuple[tuple, Any]]:
    lower = {n.lower() for n in names}
    out = []
    for path, key, value in _walk(payload):
        if isinstance(key, str) and key.lower() in lower:
            out.append((path, value))
    return out


def _find_total(payload: Any, total_field: str) -> float | None:
    if payload is None:
        return None
    matches = _find_fields(payload, [total_field or "total"])
    for _, value in matches:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        if isinstance(value, str):
            try:
                return float(value)
            except ValueError:
                continue
    return None


def _is_accepted(resp, payload: Any) -> bool:
    if resp.status == 0 or resp.status >= 400:
        return False
    if isinstance(payload, dict):
        for key in ("ok", "success", "paid", "accepted"):
            if key in payload and payload[key] is False:
                return False
        if "error" in payload and payload["error"]:
            return False
    return True


@dataclass
class FlowResult:
    responses: list = field(default_factory=list)
    payloads: list[Any] = field(default_factory=list)
    total: float | None = None
    accepted: bool = False


# --- flow execution ---------------------------------------------------------

def _run_flow(ctx: ScanContext, flow: dict[str, Any], transform=None) -> FlowResult:
    steps = copy.deepcopy(flow.get("steps", []))
    if transform:
        steps = transform(steps)
    identity = flow.get("identity")
    result = FlowResult()
    for step in steps:
        url = step["url"]
        if not url.startswith("http"):
            url = ctx.client.origin(ctx.base_url) + (url if url.startswith("/") else "/" + url)
        method = step.get("method", "POST").upper()
        resp = ctx.client.request(
            method,
            url,
            json_body=step.get("json") if "json" in step else None,
            form=step.get("form"),
            raw_body=step.get("raw_body"),
            headers=step.get("headers"),
            identity=identity,
        )
        result.responses.append(resp)
        result.payloads.append(resp.json if resp.json is not None else resp.body)
        if resp.status == 0:
            result.accepted = False
            break
    last = result.responses[-1] if result.responses else None
    if last is not None:
        result.accepted = _is_accepted(last, last.json)
        total_field = flow.get("total_field", "total")
        for resp in result.responses:
            t = _find_total(resp.json, total_field)
            if t is not None:
                result.total = t
    return result


def _tamper_steps(field_names: list[str], value: Any):
    def transform(steps):
        for step in steps:
            if "json" in step:
                for path, _ in _find_fields(step["json"], field_names):
                    _set_path(step["json"], path, value)
            if "form" in step:
                for k in list(step["form"]):
                    if k.lower() in {n.lower() for n in field_names}:
                        step["form"][k] = str(value)
        return steps
    return transform


def _tamper_currency(steps, hints):
    def transform(steps_in):
        for step in steps_in:
            if "json" in step:
                for path, key, value in _walk(step["json"]):
                    if isinstance(key, str) and key.lower() in hints and isinstance(value, str):
                        _set_path(step["json"], path, "IDR")
        return steps_in
    return transform(steps)


def _duplicate_key_steps(flow: dict[str, Any], field_name: str, tampered_value: Any):
    """Build a raw JSON body with the same key twice (parser-differential / pollution)."""
    steps = copy.deepcopy(flow.get("steps", []))
    for step in steps:
        if "json" in step and any(p[-1].lower() == field_name.lower() for p, _, _ in _walk(step["json"])):
            body = step.pop("json")
            rendered = json.dumps(body)
            real = _find_fields(body, [field_name])
            if real:
                orig = real[0][1]
                dup = json.dumps(body)[:-1] + f', "{field_name}": {json.dumps(tampered_value)}}}'
                if isinstance(orig, str):
                    dup = json.dumps(body)[:-1] + f', "{field_name}": "{tampered_value}"}}'
                step["raw_body"] = dup
                step["headers"] = {**step.get("headers", {}), "Content-Type": "application/json"}
    return steps


@register
class BusinessLogicCheck(Check):
    name = "business_logic"
    bug_class = "business_logic.tampering"
    risk = "active"
    description = "Price/quantity/discount/currency tampering, parameter pollution and race conditions on recipe flows"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for flow in (ctx.recipe.get("business") or {}).get("flows", []):
            findings.extend(BusinessFlowRunner(ctx, flow).run())
        findings.extend(self._race_conditions(ctx))
        return findings

    # Backwards-compatible hook used by the engine to list race checks.
    def _race_conditions(self, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        for race in ctx.recipe.get("race", []) or []:
            f = run_race(ctx, race)
            if f:
                out.append(f)
        return out


class BusinessFlowRunner:
    MAX_VARIANTS_PER_FIELD = 5

    def __init__(self, ctx: ScanContext, flow: dict[str, Any]) -> None:
        self.ctx = ctx
        self.flow = flow
        self.name = flow.get("name", "flow")
        self.price_fields = flow.get("price_fields") or ["price", "unit_price", "amount", "item_price"]
        self.quantity_fields = flow.get("quantity_fields") or ["quantity", "qty", "count", "units"]
        self.discount_fields = list(flow.get("discount_fields") or DISCOUNT_FIELD_HINTS)
        self.currency_fields = list(flow.get("currency_fields") or CURRENCY_FIELD_HINTS)
        self.identity = flow.get("identity")
        self.findings: list[Finding] = []
        self.reported: set[str] = set()

    def _responds_echo(self, resp, field: str) -> bool:
        return isinstance(resp.json, dict) and any(
            isinstance(k, str) and k.lower() == field.lower() for _, k, _ in _walk(resp.json)
        )

    def run(self) -> list[Finding]:
        baseline = _run_flow(self.ctx, self.flow)
        if not baseline.accepted:
            self.ctx.log(f"[business:{self.name}] baseline flow not accepted, skipping")
            return []
        base_total = baseline.total
        self.base_total = base_total

        self._test_price(base_total, baseline)
        self._test_quantity(base_total, baseline)
        self._test_currency()
        self._test_duplicate_keys()
        return self.findings

    def _fields_in_flow(self, names: list[str]) -> list[str]:
        present: list[str] = []
        lower_present: dict[str, str] = {}
        for step in self.flow.get("steps", []):
            if "json" in step:
                for _, key, _ in _walk(step["json"]):
                    if isinstance(key, str):
                        lower_present[key.lower()] = key
            if "form" in step:
                for key in step["form"]:
                    lower_present[str(key).lower()] = key
        for n in names:
            if n.lower() in lower_present and n.lower() not in present:
                present.append(lower_present[n.lower()])
        return present

    def _emit(self, key: str, finding: Finding) -> None:
        if key in self.reported:
            return
        self.reported.add(key)
        self.findings.append(finding)

    def _test_price(self, base_total: float | None, baseline: FlowResult) -> None:
        fields = self._fields_in_flow(self.price_fields)
        if not fields:
            return
        field = fields[0]
        for label, value in PRICE_VARIANTS[: self.MAX_VARIANTS_PER_FIELD]:
            result = _run_flow(self.ctx, self.flow, _tamper_steps([field], value))
            last = result.responses[-1] if result.responses else None
            if last is None or not result.accepted:
                continue
            tampered_total = result.total
            echo = any(self._responds_echo(r, field) for r in result.responses)
            accepted_price = _echoed_value(result.responses, field)
            if base_total is not None and base_total > 0:
                cheaper = tampered_total is not None and tampered_total < base_total * 0.9
                if cheaper:
                    self._emit(
                        "price",
                        Finding(
                            title=f"Price tampering accepted in '{self.name}': {label} ({value}) reduces order total",
                            bug_class="business_logic.price_tampering",
                            severity="critical",
                            url=self._step_url(),
                            method="POST",
                            parameter=field,
                            confidence="confirmed",
                            description=(
                                f"Flow '{self.name}' was executed with {field}={value!r}. "
                                f"Baseline total was {base_total}, tampered total is {tampered_total} and the "
                                "server accepted the order. The client-supplied price is trusted."
                            ),
                            impact="Attackers can buy products for free or a fraction of the price, causing direct financial loss.",
                            remediation=f"Never accept prices/totals from the client. Look up {field} server-side by product id and recompute totals.",
                            cwe="CWE-472",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
                            evidence=[r.evidence(f"variant: {label}") for r in result.responses[-2:]],
                            tags=["business_logic", "price_tampering", "ecommerce"],
                        ),
                    )
                    return
            if accepted_price is not None and _numeric(accepted_price) is not None and base_total is None:
                if _numeric(accepted_price) <= 0 or abs(_numeric(accepted_price)) < 0.05:
                    self._emit(
                        "price-echo",
                        Finding(
                            title=f"Server echoes tampered price {value!r} in '{self.name}'",
                            bug_class="business_logic.price_tampering",
                            severity="high",
                            url=self._step_url(),
                            method="POST",
                            parameter=field,
                            confidence="likely",
                            description=f"Response reflected {field}={accepted_price!r} after tampering; verify pricing impact manually.",
                            remediation="Derive prices server-side.",
                            cwe="CWE-472",
                            evidence=[r.evidence(f"variant: {label}") for r in result.responses[-1:]],
                            tags=["business_logic", "price_tampering"],
                        ),
                    )
                    return

    def _test_quantity(self, base_total: float | None, baseline: FlowResult) -> None:
        fields = self._fields_in_flow(self.quantity_fields)
        if not fields:
            return
        field = fields[0]
        for label, value in QTY_VARIANTS[: self.MAX_VARIANTS_PER_FIELD]:
            result = _run_flow(self.ctx, self.flow, _tamper_steps([field], value))
            last = result.responses[-1] if result.responses else None
            if last is None or not result.accepted:
                continue
            tampered_total = result.total
            if value < 0 or value == 0:
                if base_total is not None and base_total > 0 and (
                    tampered_total is None or tampered_total <= 0 or tampered_total < base_total * 0.9
                ):
                    self._emit(
                        "qty-neg",
                        Finding(
                            title=f"Quantity tampering accepted in '{self.name}': {label} ({value})",
                            bug_class="business_logic.quantity_tampering",
                            severity="high",
                            url=self._step_url(),
                            method="POST",
                            parameter=field,
                            confidence="confirmed",
                            description=(
                                f"Flow '{self.name}' accepted {field}={value!r}. Baseline total {base_total}, "
                                f"tampered total {tampered_total}; negative/zero quantities are not rejected."
                            ),
                            impact="Negative quantities create credit, free items or distorted totals; zero quantity bypasses purchase limits.",
                            remediation=f"Validate {field} server-side as an integer >= 1 and <= stock/limit.",
                            cwe="CWE-1284",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
                            evidence=[r.evidence(f"variant: {label}") for r in result.responses[-2:]],
                            tags=["business_logic", "quantity_tampering"],
                        ),
                    )
                    continue
                if tampered_total is None and self._responds_echo(last, field):
                    self._emit(
                        "qty-neg-echo",
                        Finding(
                            title=f"Server accepted {label} ({value}) for '{field}' in '{self.name}'",
                            bug_class="business_logic.quantity_tampering",
                            severity="medium",
                            url=self._step_url(),
                            method="POST",
                            parameter=field,
                            confidence="likely",
                            description=f"Accepted {field}={value!r} with HTTP {last.status}; manually confirm the resulting order/stock state.",
                            remediation=f"Validate {field} as an integer in [1, stock].",
                            cwe="CWE-1284",
                            evidence=[last.evidence(f"variant: {label}")],
                            tags=["business_logic", "quantity_tampering"],
                        ),
                    )
                    continue
            if value >= 1_000_000_000 and base_total is not None and tampered_total is not None:
                if tampered_total >= base_total * 1000:
                    self._emit(
                        "qty-huge",
                        Finding(
                            title=f"Unbounded quantity accepted in '{self.name}': {field}={value}",
                            bug_class="business_logic.quantity_limit_bypass",
                            severity="high",
                            url=self._step_url(),
                            method="POST",
                            parameter=field,
                            confidence="confirmed",
                            description=(
                                f"{field}={value} was accepted (total scaled from {base_total} to {tampered_total}) "
                                "without stock or per-order limits."
                            ),
                            impact="Stock exhaustion, integer overflow in totals, or buying restricted quantities.",
                            remediation=f"Enforce stock and per-order maximum for {field} server-side; use bounded integers.",
                            cwe="CWE-190",
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L",
                            evidence=[r.evidence(f"variant: {label}") for r in result.responses[-2:]],
                            tags=["business_logic", "quantity_tampering", "integer_overflow"],
                        ),
                    )
                    return
            if isinstance(value, float) and value < 1 and self._responds_echo(last, field):
                self._emit(
                    "qty-float",
                    Finding(
                        title=f"Fractional quantity accepted in '{self.name}': {field}={value}",
                        bug_class="business_logic.quantity_validation",
                        severity="low",
                        url=self._step_url(),
                        method="POST",
                        parameter=field,
                        confidence="likely",
                        description=f"Server accepted non-integer {field}={value}; verify stock/rounding behaviour.",
                        remediation=f"Validate {field} as an integer.",
                        cwe="CWE-20",
                        evidence=[last.evidence(f"variant: {label}")],
                        tags=["business_logic", "quantity_tampering"],
                    ),
                )
                return

    def _test_currency(self) -> None:
        fields = self._fields_in_flow(self.currency_fields)
        if not fields:
            return
        result = _run_flow(self.ctx, self.flow, _tamper_currency(None, {f.lower() for f in fields}))
        last = result.responses[-1] if result.responses else None
        if last is None or not result.accepted:
            return
        self._emit(
            "currency",
            Finding(
                title=f"Currency swap accepted without conversion in '{self.name}'",
                bug_class="business_logic.currency_manipulation",
                severity="high",
                url=self._step_url(),
                method="POST",
                parameter=fields[0],
                confidence="likely",
                description=(
                    f"Changing {fields[0]} to 'IDR' kept the same numeric amount and the server accepted it "
                    f"(total={result.total}). Verify whether conversion is applied."
                ),
                impact="Paying a strong-currency amount in a weak currency (or vice versa) at a huge discount.",
                remediation="Derive currency and FX rate server-side from the store/account; validate the currency code.",
                cwe="CWE-472",
                evidence=[r.evidence("variant: currency changed to IDR, amount unchanged") for r in result.responses[-2:]],
                tags=["business_logic", "currency"],
            ),
        )

    def _test_duplicate_keys(self) -> None:
        fields = self._fields_in_flow(self.price_fields)
        if not fields:
            return
        field = fields[0]
        steps = _duplicate_key_steps(self.flow, field, 0)
        if not any("raw_body" in s for s in steps):
            return
        result = _run_flow(self.ctx, {**self.flow, "steps": steps})
        last = result.responses[-1] if result.responses else None
        if last is None or not result.accepted:
            return
        base_total = getattr(self, "base_total", None)
        if base_total is not None and result.total is not None and result.total < base_total * 0.9:
            self._emit(
                "dupkey",
                Finding(
                    title=f"JSON duplicate-key price pollution accepted in '{self.name}'",
                    bug_class="business_logic.parameter_pollution",
                    severity="high",
                    url=self._step_url(),
                    method="POST",
                    parameter=field,
                    confidence="confirmed",
                    description=(
                        f"Sending a JSON body with {field!r} twice (original then 0) was accepted with total "
                        f"{result.total} vs baseline {base_total}: parser differential between validation and use."
                    ),
                    impact="Bypasses price validation that reads the first key while checkout reads the last.",
                    remediation="Reject duplicate keys / parse once with a strict parser, and price server-side.",
                    cwe="CWE-235",
                    evidence=[last.evidence("raw duplicate JSON key")],
                    tags=["business_logic", "parameter_pollution"],
                ),
            )

    def _step_url(self) -> str:
        steps = self.flow.get("steps", [])
        if not steps:
            return self.ctx.base_url
        url = steps[-1]["url"]
        if url.startswith("http"):
            return url
        return self.ctx.client.origin(self.ctx.base_url) + (url if url.startswith("/") else "/" + url)


def _numeric(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _echoed_value(responses, field: str) -> Any:
    for resp in reversed(responses):
        if isinstance(resp.json, (dict, list)):
            for _, key, value in _walk(resp.json):
                if isinstance(key, str) and key.lower() == field.lower() and _numeric(value) is not None:
                    return value
    return None


def run_race(ctx: ScanContext, race: dict[str, Any]) -> Finding | None:
    url = race["url"]
    if not url.startswith("http"):
        url = ctx.client.origin(ctx.base_url) + (url if url.startswith("/") else "/" + url)
    concurrency = max(2, min(int(race.get("concurrency", 8)), 20))
    identity = race.get("identity")
    method = race.get("method", "POST").upper()
    body = race.get("json")
    form = race.get("form")
    success_field = race.get("success_field")
    max_success = int(race.get("max_success", 1))

    barrier = threading.Barrier(concurrency)

    def fire(_i: int):
        try:
            barrier.wait(timeout=5)
        except threading.BrokenBarrierError:
            pass
        return ctx.client.request(method, url, json_body=body, form=form, identity=identity)

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        responses = list(pool.map(fire, range(concurrency)))

    successes = []
    for r in responses:
        if r.status == 0 or r.status >= 400:
            continue
        payload = r.json
        if isinstance(payload, dict) and success_field:
            if payload.get(success_field) in (True, 1, "true", "ok", "success"):
                successes.append(r)
        elif isinstance(payload, dict) and "success" in payload:
            if payload.get("success") is True:
                successes.append(r)
        elif 200 <= r.status < 300:
            successes.append(r)

    if len(successes) > max_success:
        return Finding(
            title=f"Race condition in '{race.get('name', url)}': {len(successes)}/{concurrency} concurrent requests succeeded",
            bug_class="race_condition.toctou",
            severity="high",
            url=url,
            method=method,
            parameter=success_field or "concurrency",
            confidence="confirmed",
            description=(
                f"{concurrency} concurrent identical requests were sent; {len(successes)} succeeded while only "
                f"{max_success} should be possible. The state check and update are not atomic."
            ),
            impact="Double-spending gift cards/coupons, duplicate withdrawals, exceeding limits, buying limited stock multiple times.",
            remediation="Guard check-and-update with a database transaction/row lock or unique constraint; make operations idempotent.",
            cwe="CWE-367",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
            evidence=[r.evidence(f"concurrent request {i + 1}") for i, r in enumerate(successes[:4])],
            tags=["race_condition", "business_logic"],
        )
    return None
