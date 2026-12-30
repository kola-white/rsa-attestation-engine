from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
import unittest
import sys
from types import SimpleNamespace
from unittest.mock import patch
import handler


class Metrics:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def put_metric_data(self, **packet):
        self.calls.append(packet)
        if self.fail:
            raise ValueError("private-provider-error-and-secret")


class SES:
    def __init__(self, fail=False, enabled=True):
        self.fail, self.enabled = fail, enabled

    def get_account(self):
        if self.fail:
            raise ValueError("private-provider-error-and-secret")
        return {"SendingEnabled": self.enabled, "ProductionAccessEnabled": True, "EnforcementStatus": "HEALTHY"}


class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 20, tzinfo=timezone.utc)
        self.env = {"MCP_EXPECTED_MODE": "HELD", **{name: (self.now + timedelta(days=1)).isoformat()
                    for name, _ in handler.DEADLINES.values()}}

    def test_held_mode_never_calls_readiness_or_claims_healthy(self):
        called = []
        def observe(signal):
            called.append(signal)
            return {"API": 0, "Auth": 3, "Website": 1}[signal]
        cw = Metrics()
        with redirect_stdout(io.StringIO()):
            result = handler.collect(cw, SES(), self.env, self.now, observe)
        states = {d["Dimensions"][0]["Value"]: d["Value"] for d in cw.calls[0]["MetricData"] if "Dimensions" in d}
        self.assertEqual(states, {"API": 0, "Auth": 3, "Website": 1, "MCPReadiness": 4, "SESAccount": 0})
        self.assertNotIn("MCPReadiness", called)
        self.assertEqual(result["series"], 8)

    def test_unknown_deadlines_and_source_failure_never_become_positive(self):
        cw = Metrics()
        def fail(signal):
            raise ValueError("private-provider-error-and-secret")
        log = io.StringIO()
        with redirect_stdout(log):
            result = handler.collect(cw, SES(fail=True), {}, self.now, fail)
        self.assertEqual(result["series"], 5)
        self.assertNotIn("secret", log.getvalue())
        self.assertTrue(all(d["Value"] in (3, 4) for d in cw.calls[0]["MetricData"]))

    def test_live_sources_independent_and_paused_sending_unhealthy(self):
        env = dict(self.env, MCP_EXPECTED_MODE="LIVE")
        with redirect_stdout(io.StringIO()):
            cw = Metrics()
            handler.collect(cw, SES(enabled=False), env, self.now, lambda signal: 2 if signal == "MCPReadiness" else 0)
        states = {d["Dimensions"][0]["Value"]: d["Value"] for d in cw.calls[0]["MetricData"] if "Dimensions" in d}
        self.assertEqual(states["MCPReadiness"], 2)
        self.assertEqual(states["API"], 0)
        self.assertEqual(states["SESAccount"], 1)

    def test_invalid_event_rejected_before_sdk_and_weekly_held(self):
        with self.assertRaisesRegex(RuntimeError, "OPS_EVENT_NOT_ALLOWED"):
            handler.lambda_handler({"action": "collect", "url": "http://private.example"}, None)
        self.assertEqual(handler.lambda_handler({"action": "weekly_digest"}, None), {"status": "HELD_OM03_NOT_ENABLED"})

    def test_real_handler_boundary_uses_role_clients_and_fixed_endpoints(self):
        cw = Metrics()
        clients = []
        def client(name, **kwargs):
            clients.append((name, kwargs))
            return cw if name == "cloudwatch" else SES()
        modules = {"boto3": SimpleNamespace(client=client), "botocore": SimpleNamespace(),
                   "botocore.config": SimpleNamespace(Config=lambda **kwargs: kwargs)}
        original = handler.collect
        with patch.dict(sys.modules, modules), patch.dict(handler.os.environ, self.env, clear=True), \
             patch.object(handler, "collect", wraps=lambda cloud, ses, env, now: original(cloud, ses, env, self.now, lambda signal: 0)), \
             redirect_stdout(io.StringIO()):
            result = handler.lambda_handler({"action": "collect"}, None)
        self.assertEqual(result["status"], "METRICS_ACCEPTED")
        self.assertEqual([name for name, _ in clients], ["cloudwatch", "sesv2"])
        self.assertEqual(clients[0][1]["endpoint_url"], "https://monitoring.us-west-1.amazonaws.com")
        self.assertEqual(clients[0][1]["config"]["retries"], {"total_max_attempts": 1})

    def test_ambiguous_metric_delivery_not_retried_or_exposed(self):
        cw = Metrics(fail=True)
        with self.assertRaisesRegex(RuntimeError, "^OPS_METRIC_DELIVERY_UNCONFIRMED$"):
            handler.collect(cw, SES(), self.env, self.now, lambda signal: 0)
        self.assertEqual(len(cw.calls), 1)

    def test_probe_boundary(self):
        class Response:
            status = 200
            headers = {}
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self, size): return b'{"ok":"true"}'
        class Opener:
            def open(self, req, timeout):
                self.request = req
                return response
        response = Response()
        with patch.object(handler.urllib.request, "build_opener", return_value=Opener()):
            self.assertEqual(handler.probe("API"), 0)
            response.headers = {"Age": "301"}
            self.assertEqual(handler.probe("API"), 2)
            response.headers = {}
            self.assertEqual(handler.probe("Auth"), 1)  # Wrong actual producer body.
        self.assertEqual(handler.probe("http://private.example"), 3)
        self.assertIsNone(handler.NoRedirect().redirect_request(None, None, 302, "", {}, "http://private.example"))

    def test_sample_readiness_never_hides_missing_expired_or_held_participant(self):
        sample = {"synthetic": True, "ready": True, "reviewRequired": False,
                  "until": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()}
        class Response:
            status = 200
            headers = {}
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self, size): return json.dumps(body).encode()
        opener = SimpleNamespace(open=lambda *args, **kwargs: Response())
        with patch.object(handler.urllib.request, "build_opener", return_value=opener), patch.dict(handler.os.environ, {"MCP_EXPECT_REVIEWER_SAMPLE": "1"}):
            body = {"ready": True, "reviewerSample": sample}
            self.assertEqual(handler.probe("MCPReadiness"), handler.HEALTHY)
            for broken in ({"ready": True}, {"ready": False, "reviewerSample": sample},
                           {"ready": True, "reviewerSample": dict(sample, ready=False)},
                           {"ready": True, "reviewerSample": dict(sample, reviewRequired=True)},
                           {"ready": True, "reviewerSample": dict(sample, synthetic=False)},
                           {"ready": True, "reviewerSample": dict(sample, until="2020-01-01T00:00:00Z")}):
                body = broken
                self.assertNotEqual(handler.probe("MCPReadiness"), handler.HEALTHY)

    def test_static_cdn_age_is_not_probe_staleness(self):
        class Response:
            status = 200
            # Actual Vercel production response observed during integration.
            headers = {"Age": "4906", "X-Vercel-Cache": "HIT"}
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self, size):
                raise AssertionError("Cached health bodies must not bypass age checks")
        response = Response()
        opener = SimpleNamespace(open=lambda *args, **kwargs: response)
        with patch.object(handler.urllib.request, "build_opener", return_value=opener):
            self.assertEqual(handler.probe("Website"), handler.HEALTHY)
            for signal in ("API", "Auth", "MCPReadiness"):
                self.assertEqual(handler.probe(signal), handler.STALE)
            for age in ("invalid", "-1"):
                response.headers = {"Age": age}
                for signal in handler.URLS:
                    self.assertEqual(handler.probe(signal), handler.UNAVAILABLE)
            response.headers = {"Age": "4906"}
            response.status = 503
            self.assertEqual(handler.probe("Website"), handler.UNHEALTHY)

    def test_static_website_transport_failure_is_not_healthy(self):
        def fail(*args, **kwargs):
            raise handler.ssl.SSLError("synthetic TLS failure")
        opener = SimpleNamespace(open=fail)
        with patch.object(handler.urllib.request, "build_opener", return_value=opener):
            self.assertEqual(handler.probe("Website"), handler.UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
