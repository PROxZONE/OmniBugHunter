"""Compare responses and confirm blind behaviour with repeated, randomised rounds."""

from __future__ import annotations

import html
import json
import math
import random
import re
import secrets
import statistics
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import quote, quote_plus, urlsplit

from ..http import Response
from .base import ScanContext
from .insertion import Point, baseline, send

_DYNAMIC: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?"), "<time>"),
    (re.compile(r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,? [^<\n]{5,40}?\d\d:\d\d(?::\d\d)?(?: \w{3,4})?"), "<time>"),
    (re.compile(r"\b\d\d?:\d\d:\d\d(?:\.\d+)?\b"), "<time>"),
    (re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{16,}\b", re.I), "<hex>"),
    (re.compile(r"\b1[6-9]\d{8}(?:\d{3})?\b"), "<epoch>"),
    (re.compile(r"(nonce=[\"'])[^\"']+", re.I), r"\1<nonce>"),
    (re.compile(r"((?:csrf|xsrf|token|nonce)[^<>]{0,60}?(?:value|content)=[\"'])[^\"']+", re.I), r"\1<token>"),
    (re.compile(r"\b\d+(?:\.\d+)? ?(?:ms|seconds?|secs?)\b", re.I), "<duration>"),
    (re.compile(r"0x[0-9a-f]{6,}", re.I), "<address>"),
)
_TOKENS = re.compile(r"\w+|[^\w\s]")


def reflections(value: str) -> list[str]:
    """How a value may appear in a page once the page itself is HTML-unescaped, longest first."""
    forms = {value, json.dumps(value)[1:-1], quote(value, safe=""), quote_plus(value), value.replace("'", "\\'"), value.replace("'", "''"), value.strip()}
    return sorted((f for f in forms if f), key=len, reverse=True)


def clean(body: str, *values: str) -> str:
    """Page text without the given reflected values and without parts that change on every load."""
    text = html.unescape(body)
    for value in values:
        for form in reflections(value):
            text = text.replace(form, "")
    for pattern, placeholder in _DYNAMIC:
        text = pattern.sub(placeholder, text)
    return " ".join(text.split())


def similarity(a: str, b: str) -> float:
    """1.0 for the same words, 0.0 for nothing in common. Order is ignored, which keeps it fast on big pages."""
    if a == b:
        return 1.0
    left, right = Counter(_TOKENS.findall(a[:200_000])), Counter(_TOKENS.findall(b[:200_000]))
    total = sum(left.values()) + sum(right.values())
    return 2 * sum((left & right).values()) / total if total else 1.0


def token(prefix: str = "zq") -> str:
    return prefix + "".join(secrets.choice("bcdfghjkmnpqrstvwxyz23456789") for _ in range(8))


@dataclass
class Verdict:
    """Outcome of a confirmed oracle: the payloads used and evidence for the report."""

    true_value: str = ""
    false_value: str = ""
    responses: list[tuple[str, Response]] = field(default_factory=list)
    detail: str = ""

    def evidence(self) -> list[dict]:
        return [resp.evidence(note) for note, resp in self.responses]


def _view(resp: Response, *values: str) -> str:
    return f"{resp.status} {resp.header('location')} " + clean(resp.body, *values)


def _numbers(value: str) -> list[str]:
    """The random numbers inside a payload. Removing them hides a changed echo of the payload, e.g. without quotes."""
    return sorted(set(re.findall(r"\d{4,}", value)), key=len, reverse=True)


def boolean_oracle(
    ctx: ScanContext,
    point: Point,
    true_of: Callable[[int, int], str],
    false_of: Callable[[int, int], str],
    rounds: int = 3,
) -> Verdict | None:
    """Confirm that a condition inside the value decides which page comes back.

    ``true_of(n, m)`` must behave like the original value and ``false_of(n, m)`` must not. Both may differ
    only in their numbers, which are removed before comparing. New random numbers are used in every round, so a cached, random or text-searching page cannot pass by luck.
    """
    base = baseline(ctx, point)
    if base.status == 0 or base.status >= 500:
        return None
    base_view = _view(base, point.value)
    stable: bool | None = None
    verdict = Verdict()
    false_views: list[str] = []
    for i in range(rounds):
        n = random.randint(1000, 9000)
        m = n + random.randint(1, 900)
        true_value, false_value = true_of(n, m), false_of(n, m)
        yes = send(ctx, point, true_value, fresh=i > 0)
        if yes.status != base.status:
            return None
        yes_view = _view(yes, true_value, *_numbers(true_value), point.value)
        if yes_view != base_view:
            if stable is None:
                again = baseline(ctx, point, fresh=True)
                stable = _view(again, point.value) == base_view
            if stable or similarity(yes_view, base_view) < 0.97:
                return None
        no = send(ctx, point, false_value, fresh=i > 0)
        if no.status == 0:
            return None
        no_view = _view(no, false_value, *_numbers(false_value), point.value)
        if no_view == yes_view:
            return None
        if stable is False and similarity(no_view, yes_view) > similarity(yes_view, base_view) - 0.04:
            return None
        false_views.append(no_view)
        if i == 0:
            verdict.true_value, verdict.false_value = true_value, false_value
            verdict.responses = [("original value", base), (f"condition is true: {true_value}", yes), (f"condition is false: {false_value}", no)]
    if stable is None:
        again = baseline(ctx, point, fresh=True)
        if _view(again, point.value) != base_view:  # the page changes by itself, so an exact match proves little
            return None
    if any(similarity(view, false_views[0]) < 0.9 for view in false_views[1:]):
        return None
    verdict.detail = f"{rounds} rounds with different random numbers all agreed"
    return verdict


def time_oracle(ctx: ScanContext, point: Point, payload_of: Callable[[int], str]) -> Verdict | None:
    """Confirm that the server waits exactly as long as the value asks it to."""
    base = baseline(ctx, point)
    if base.status == 0:
        return None
    samples: list[float] = ctx.extra.setdefault("latency", {}).setdefault(id(point.ep), [base.elapsed_ms])
    usual = statistics.median(samples) / 1000
    delay = 2 if usual < 0.2 else math.ceil(2 + min(3.0, 3 * usual))
    limit = max(ctx.guard.policy.timeout, 2 * delay + 8)
    first = send(ctx, point, payload_of(delay), fresh=True, timeout=limit)
    if first.elapsed_ms < delay * 950:
        if first.status and len(samples) < 9:
            samples.append(first.elapsed_ms)
        return None
    # The slow answer may be a coincidence: it must disappear without the delay and grow with a longer one.
    quick = send(ctx, point, payload_of(0), fresh=True, timeout=limit)
    if quick.status == 0 or quick.elapsed_ms > (usual + delay * 0.6) * 1000:
        return None
    longer = send(ctx, point, payload_of(2 * delay), fresh=True, timeout=limit)
    if longer.elapsed_ms < 2 * delay * 950:
        return None
    again = send(ctx, point, payload_of(0), fresh=True, timeout=limit)
    if again.status == 0 or again.elapsed_ms > (usual + delay * 0.6) * 1000:
        return None
    seconds = [r.elapsed_ms / 1000 for r in (first, quick, longer, again)]
    return Verdict(
        true_value=payload_of(delay),
        responses=[(f"asked to wait {delay}s, took {seconds[0]:.1f}s", first), (f"asked to wait 0s, took {seconds[1]:.1f}s", quick), (f"asked to wait {2 * delay}s, took {seconds[2]:.1f}s", longer)],
        detail=f"delays of {delay}/0/{2 * delay}/0 s were followed: " + ", ".join(f"{s:.1f}s" for s in seconds),
    )


class NotFoundOracle:
    """Recognise "page does not exist" answers, including sites that answer 200 for everything."""

    def __init__(self, ctx: ScanContext) -> None:
        self.ctx = ctx
        self._profiles: dict[tuple[str, str], tuple[int, str, str] | None] = {}

    def _profile(self, url: str) -> tuple[int, str, str] | None:
        split = urlsplit(url)
        name = split.path.rsplit("/", 1)[-1]
        ext = "." + name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else "." if name.startswith(".") else ""
        folder = split.path.rsplit("/", 1)[0]
        key = (folder, ext)
        if key not in self._profiles:
            word = token("nf")
            missing = f".{word}" if ext == "." else f"{word}{ext}"
            resp = self.ctx.client.get(f"{split.scheme}://{split.netloc}{folder}/{missing}")
            self._profiles[key] = (resp.status, _redirect_target(resp), clean(resp.body, missing, word)) if resp.status else None
        return self._profiles[key]

    def is_missing(self, resp: Response) -> bool:
        if resp.status in (0, 404, 410) or resp.status >= 500:
            return True
        profile = self._profile(resp.url)
        if profile is None or profile[0] != resp.status:
            return False
        if resp.status in (301, 302, 303, 307, 308):
            return profile[1] == _redirect_target(resp)
        if resp.status in (401, 403):
            return True
        name = urlsplit(resp.url).path.rsplit("/", 1)[-1]
        return similarity(clean(resp.body, name), profile[2]) > 0.9


def _redirect_target(resp: Response) -> str:
    split = urlsplit(resp.header("location"))
    return f"{split.netloc}{split.path}" if split.path.strip("/") else split.netloc


def not_found(ctx: ScanContext) -> NotFoundOracle:
    oracle = ctx.extra.get("not_found")
    if oracle is None:
        oracle = ctx.extra["not_found"] = NotFoundOracle(ctx)
    return oracle
