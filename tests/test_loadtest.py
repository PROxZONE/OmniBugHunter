"""Capacity / load testing: it measures throughput, backs off on strain, and refuses where it must."""

import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ombh.loadtest import MAX_WORKERS, LoadPlan, run_load
from ombh.scope import ScopePolicy, ScopeViolation


class _Server:
    def __init__(self, handler):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _handler(status=200, delay=0.0):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_GET(self):
            if delay:
                time.sleep(delay)
            body = b"ok"
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return H


def _policy(target, **program):
    data = {
        "engagement": "load-test",
        "authorized": True,
        "authorization_note": "own test server",
        "targets": [target],
        "allow_local": True,
    }
    if program:
        data["program"] = program
    return ScopePolicy.from_dict(data)


class LoadTests(unittest.TestCase):
    def test_measures_throughput_and_finishes(self):
        srv = _Server(_handler())
        self.addCleanup(srv.close)
        result = run_load(_policy(srv.base), LoadPlan(url=srv.base, ramp=(1, 3), stage_seconds=0.5))
        self.assertEqual(len(result.stages), 2)
        self.assertGreater(result.stages[0].requests, 0)
        self.assertGreater(result.best_throughput, 0)
        self.assertIn("without the target showing strain", result.stopped_reason)
        self.assertEqual(result.stages[0].error_rate, 0.0)

    def test_stops_when_errors_climb(self):
        srv = _Server(_handler(status=500))
        self.addCleanup(srv.close)
        result = run_load(_policy(srv.base), LoadPlan(url=srv.base, ramp=(2, 10, 50), stage_seconds=0.5))
        # Every response is a 500, so it must stop after the very first stage.
        self.assertEqual(len(result.stages), 1)
        self.assertIn("error rate", result.stopped_reason)
        self.assertGreater(result.stages[0].error_rate, 0.9)

    def test_vdp_is_refused(self):
        policy = ScopePolicy.from_dict({
            "engagement": "gov", "authorized": True, "authorization_note": "under the VDP",
            "targets": ["https://agency.gov"],
            "program": {"type": "vdp", "policy_url": "https://agency.gov/vdp", "automated_tools_allowed": True},
        })
        with self.assertRaises(ScopeViolation) as cm:
            run_load(policy, LoadPlan(url="https://agency.gov", ramp=(1,), stage_seconds=0.2))
        self.assertIn("load", str(cm.exception).lower())

    def test_data_changing_method_needs_permission(self):
        # A plain owner scope grants state_change, so narrow the program to a government owner without it.
        policy = _policy("https://portal.agency.gov", type="owner", reference="asset-1", government=True, testing="active", allow=["load"])
        with self.assertRaises(ScopeViolation) as cm:
            run_load(policy, LoadPlan(url="https://portal.agency.gov", method="POST", ramp=(1,), stage_seconds=0.2))
        self.assertIn("state_change", str(cm.exception))

    def test_out_of_scope_url_is_refused(self):
        srv = _Server(_handler())
        self.addCleanup(srv.close)
        with self.assertRaises(ScopeViolation):
            run_load(_policy(srv.base), LoadPlan(url="http://example.com/", ramp=(1,), stage_seconds=0.2))

    def test_ceilings_clamp_the_plan(self):
        plan = LoadPlan(url="http://x", ramp=(1, 10_000), stage_seconds=10_000).normalised()
        self.assertTrue(all(n <= MAX_WORKERS for n in plan.ramp))
        self.assertLessEqual(plan.stage_seconds, 120)

    def test_report_renders(self):
        srv = _Server(_handler())
        self.addCleanup(srv.close)
        result = run_load(_policy(srv.base), LoadPlan(url=srv.base, ramp=(1,), stage_seconds=0.3))
        md = result.to_markdown()
        self.assertIn("Capacity test of", md)
        self.assertIn("Throughput", md)
        self.assertIn("requests per second", md)
        self.assertEqual(result.to_dict()["url"], srv.base)


if __name__ == "__main__":
    unittest.main()
