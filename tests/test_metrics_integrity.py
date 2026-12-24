"""Isolated metric aggregation and router-owned label contract.

No Flask gateway is imported and no route, provider, scanner, credentials,
or live telemetry are used. Only the metric functions and the literal two
metric call-site expressions are exercised with synthetic fixtures.
"""
from __future__ import annotations

import ast
import importlib.util
import math
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = "FICTIONAL-UNMATCHED-PATH"


class MetricFixture:
    def __init__(self, _name, _description, _labels, **_):
        self.values = {}

    def labels(self, *labels):
        values = self.values.setdefault(tuple(labels), [])
        return types.SimpleNamespace(
            inc=lambda value=1: values.append(value),
            observe=lambda value: values.append(value),
        )


def load_metrics():
    fake = types.ModuleType("prometheus_client")
    fake.Counter = MetricFixture
    fake.Histogram = MetricFixture
    fake.generate_latest = lambda: b""
    fake.CONTENT_TYPE_LATEST = "text/plain"
    name = "qc_inert_metrics_fixture"
    spec = importlib.util.spec_from_file_location(name, ROOT / "core/metrics.py")
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"prometheus_client": fake, name: module}):
        spec.loader.exec_module(module)
    return module


def gateway_source():
    return ast.parse((ROOT / "api/gateway.py").read_text(encoding="utf-8"))


def after_request_route_statement():
    # Evaluate ONLY the route-label assignment from the exact source,
    # never the gateway, its route handlers, or authorization middleware.
    handler = next(
        node for node in ast.walk(gateway_source())
        if isinstance(node, ast.FunctionDef) and node.name == "_after_request"
    )
    return next(
        statement for statement in handler.body
        if any(
            isinstance(node, ast.Name) and node.id == "route" and isinstance(node.ctx, ast.Store)
            for node in ast.walk(statement)
        )
    )


def project_after_request(metrics, request):
    statement = after_request_route_statement()
    scope = {"request": request, "metrics_route_label": getattr(metrics, "metrics_route_label", None)}
    exec(compile(ast.Module(body=[statement], type_ignores=[]), "synthetic-metric-label", "exec"), scope)
    return scope["route"]


def project_budget_call(metrics, request, route, cost):
    # Evaluate only observer arguments + observer call; no budget policy or
    # limiter is imported or invoked.
    call = next(
        node for node in ast.walk(gateway_source())
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "observe_budget_cost"
    )
    scope = {
        "request": request, "rule": route, "cost": cost,
        "metrics_route_label": getattr(metrics, "metrics_route_label", None),
        "observe_budget_cost": metrics.observe_budget_cost,
    }
    eval(compile(ast.Expression(body=call), "synthetic-metric-call", "eval"), scope)


class MetricsPrivacyContract(unittest.TestCase):
    def setUp(self):
        self.metrics = load_metrics()

    def test_distinct_unmatched_paths_have_one_constant_label(self):
        for i in range(48):
            req = types.SimpleNamespace(url_rule=None, path=f"/{FIXTURE}/{i}", method="GET")
            route = project_after_request(self.metrics, req)
            self.metrics.observe_http(req.method, route, 404, 0.1)
        self.assertEqual(list(self.metrics.HTTP_REQUESTS_TOTAL.values), [("GET", "__unmatched__", "404")])
        self.assertEqual(len(self.metrics.HTTP_REQUESTS_TOTAL.values[("GET", "__unmatched__", "404")]), 48)
        self.assertNotIn(FIXTURE, repr(self.metrics.HTTP_REQUESTS_TOTAL.values))

    def test_unmatched_label_does_not_even_read_literal_path(self):
        class InertRequest:
            url_rule = None
            @property
            def path(self):
                raise AssertionError("literal path must not be inspected")
        self.assertEqual(project_after_request(self.metrics, InertRequest()), "__unmatched__")

    def test_valid_router_template_dimensions_preserved(self):
        for template in ("/api/example/<item_id>", "/api/other", "/"):
            req = types.SimpleNamespace(url_rule=types.SimpleNamespace(rule=template), path=f"/{FIXTURE}")
            self.assertEqual(project_after_request(self.metrics, req), template)

    def test_route_template_access_failure_maps_to_constant(self):
        class BrokenRule:
            @property
            def rule(self):
                raise RuntimeError("synthetic rule failure")
        request = types.SimpleNamespace(url_rule=BrokenRule(), path=f"/{FIXTURE}")
        self.assertEqual(project_after_request(self.metrics, request), "__unmatched__")

    def test_budget_observer_does_not_export_raw_unmatched_path(self):
        req = types.SimpleNamespace(method="POST", url_rule=None, path=f"/{FIXTURE}")
        project_budget_call(self.metrics, req, req.path, 3.5)
        self.assertEqual(self.metrics.BUDGET_COST_TOTAL.values, {("POST", "__unmatched__"): [3.5]})
        self.assertNotIn(FIXTURE, repr(self.metrics.BUDGET_COST_TOTAL.values))

    def test_budget_observer_preserves_router_template_for_matched_route(self):
        template = "/api/example/<item_id>"
        req = types.SimpleNamespace(method="POST", url_rule=types.SimpleNamespace(rule=template), path=f"/{FIXTURE}")
        project_budget_call(self.metrics, req, template, 2.5)
        self.assertEqual(self.metrics.BUDGET_COST_TOTAL.values, {("POST", template): [2.5]})

    def test_http_counts_do_not_publish_nonfinite_or_negative_duration(self):
        invalid = [float("nan"), float("inf"), float("-inf"), -0.5, None, "non-numeric"]
        for value in invalid:
            with self.subTest(value=value):
                self.metrics.observe_http("GET", "/api/example", 200, value)
        self.assertEqual(self.metrics.HTTP_REQUESTS_TOTAL.values, {("GET", "/api/example", "200"): [1] * len(invalid)})
        self.assertEqual(self.metrics.HTTP_REQUEST_DURATION_SECONDS.values, {})

    def test_ordinary_and_zero_duration_preserve_valid_observations(self):
        for value in [0, 0.01, "0.25"]:
            self.metrics.observe_http("get", "/api/example", 200, value)
        self.assertEqual(self.metrics.HTTP_REQUEST_DURATION_SECONDS.values, {("GET", "/api/example"): [0.0, 0.01, 0.25]})

    def test_nonfinite_negative_zero_and_invalid_costs_never_reach_counter(self):
        for value in [float("nan"), float("inf"), float("-inf"), -1, 0, None, "non-numeric"]:
            with self.subTest(value=value):
                self.metrics.observe_budget_cost("POST", "/api/example", value)
        self.assertEqual(self.metrics.BUDGET_COST_TOTAL.values, {})

    def test_valid_costs_remain_numeric_and_finite(self):
        self.metrics.observe_budget_cost("POST", "/api/example", 2.5)
        self.metrics.observe_budget_cost("post", "/api/example", "1.25")
        self.assertEqual(self.metrics.BUDGET_COST_TOTAL.values, {("POST", "/api/example"): [2.5, 1.25]})
        self.assertTrue(all(math.isfinite(v) for v in self.metrics.BUDGET_COST_TOTAL.values[("POST", "/api/example")]))

    def test_unknown_method_vocabulary_is_bounded_across_all_three_metrics(self):
        for i in range(40):
            method = f"FICTIONAL-METHOD-{i}"
            self.metrics.observe_http(method, "__unmatched__", 405, 0.1)
            self.metrics.observe_denial("global", method, "__unmatched__")
            self.metrics.observe_budget_cost(method, "__unmatched__", 1)
        self.assertEqual(list(self.metrics.HTTP_REQUESTS_TOTAL.values), [("OTHER", "__unmatched__", "405")])
        self.assertEqual(list(self.metrics.HTTP_REQUEST_DURATION_SECONDS.values), [("OTHER", "__unmatched__")])
        self.assertEqual(list(self.metrics.RATE_LIMIT_DENIED_TOTAL.values), [("global", "OTHER", "__unmatched__")])
        self.assertEqual(list(self.metrics.BUDGET_COST_TOTAL.values), [("OTHER", "__unmatched__")])

    def test_legitimate_methods_and_denial_scopes_preserved(self):
        for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"):
            self.metrics.observe_http(method, "/api/example", 200, 0.01)
        for scope in ("global", "endpoint", "budget"):
            self.metrics.observe_denial(scope, "POST", "/api/example")
        self.assertEqual(len(self.metrics.HTTP_REQUESTS_TOTAL.values), 9)
        self.assertEqual(set(self.metrics.RATE_LIMIT_DENIED_TOTAL.values), {(s, "POST", "/api/example") for s in ("global", "endpoint", "budget")})


if __name__ == "__main__":
    unittest.main()
