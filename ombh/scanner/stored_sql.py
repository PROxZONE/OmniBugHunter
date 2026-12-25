"""Second-order SQL injection: a value is stored safely now and breaks another query later."""

from __future__ import annotations

from ..http import Response
from ..models import Finding
from .analysis import token
from .base import Check, ScanContext, register
from .errors import new_error
from .injection import SQL_VECTOR
from .insertion import Point, all_points, point_finding, send

_LIMITS = {"quick": (5, 10), "normal": (20, 30), "deep": (60, 80)}  # fields, pages


@register
class SecondOrderSqlCheck(Check):
    name = "second_order_sqli"
    bug_class = "injection.sql_second_order"
    risk = "active"
    order = 91  # after stored_xss
    description = "Second-order SQL injection: saves a value with a quote, then revisits other pages and looks for a new database error that a doubled quote repairs"

    def run(self, ctx: ScanContext) -> list[Finding]:
        most_points, most_pages = _LIMITS[ctx.depth]
        points = all_points(ctx, ("form", "json"), ("POST", "PUT", "PATCH"))[:most_points]
        if not points:
            return []
        pages = self._pages(ctx)[:most_pages]

        def visit(place: tuple[str, str]) -> tuple[tuple[str, str], Response]:
            return place, ctx.client.get(place[0], identity=place[1] or None)

        # Earlier checks may have left a broken value behind, so the original values are saved first.
        usable = [p for p in points if 200 <= send(ctx, p, p.value, fresh=True).status < 400]
        before = dict(ctx.map(visit, pages))
        marks: dict[int, str] = {}
        for point in usable:  # one after the other: the last saved value must be known
            marks[id(point)] = token("so")
            send(ctx, point, f"{point.value}{marks[id(point)]}'", fresh=True)
        broken = [(place, resp) for place, resp in ctx.map(visit, pages) if place in before and new_error("sql", resp.body, before[place].body)[0]]
        findings = []
        named: set[int] = set()
        if broken:
            for point in usable:  # repair everything first, then break one field at a time
                send(ctx, point, f"{point.value}{marks[id(point)]}''", fresh=True)
        for place, resp in broken:
            product, message = new_error("sql", resp.body, before[place].body)
            repaired = visit(place)[1]
            healthy = not new_error("sql", repaired.body, before[place].body)[0]
            for point in usable:
                if id(point) in named:
                    continue
                shown = marks[id(point)] in resp.body[max(0, resp.body.find(message) - 300) :][:1200]
                if healthy:
                    send(ctx, point, f"{point.value}{marks[id(point)]}'", fresh=True)
                    one = visit(place)[1]
                    send(ctx, point, f"{point.value}{marks[id(point)]}''", fresh=True)
                    if not new_error("sql", one.body, before[place].body)[0]:
                        continue
                    evidence = [before[place].evidence("page before"), one.evidence("page after a quote was saved"), visit(place)[1].evidence("page after the quote was doubled")]
                elif shown:
                    evidence = [before[place].evidence("page before"), resp.evidence("page after a quote was saved")]
                else:
                    continue
                named.add(id(point))
                findings.append(self._finding(point, place[0], product, message, healthy, evidence))
                break
        for point in usable:  # leave the original value behind
            send(ctx, point, point.value, fresh=True)
        return findings

    @staticmethod
    def _pages(ctx: ScanContext) -> list[tuple[str, str]]:
        places = {(ctx.base_url, ""): None}
        places.update({(r.url, ""): None for r in ctx.discovery.responses})
        for identity, seen in ctx.discovery.seen_as.items():
            places.update({(url, identity): None for url in seen})
        places.update({(ep.url, ep.identity): None for ep in ctx.discovery.endpoints if ep.method == "GET"})
        for ep in ctx.extra.get("recipe_endpoints") or []:
            if ep.method == "GET":
                places[(ep.url, ep.identity)] = None
        return list(places)

    def _finding(self, point: Point, page: str, product: str, message: str, sure: bool, evidence: list) -> Finding:
        return point_finding(
            point, title=f"Second-order SQL injection ({product})", bug_class=self.bug_class, severity="critical", confidence="confirmed" if sure else "likely",
            description=f"A quote saved in {point.label} later broke the database query of {page}. {product} answered: {message[:300]}" + (" The error went away when the quote was doubled." if sure else "") + " The saved value is put into a second SQL statement without protection.",
            impact="An attacker can read or change the database. Tests that only look at the direct answer miss this.", remediation="Use parameters for every query, also for values that come from your own database.",
            cwe="CWE-89", cvss_vector=SQL_VECTOR, evidence=evidence, tags=["sqli", "second-order"],
        )
