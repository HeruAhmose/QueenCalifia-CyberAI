"""Prometheus metrics for QueenCalifia CyberAI.

Metrics are intentionally minimal and stable:
- HTTP request counts and latency
- Rate-limit denials (global/endpoint/budget)
- Budget cost totals

Security:
- /metrics requires QC_METRICS_TOKEN in production.
- Missing production token configuration fails closed instead of exposing telemetry.
"""

from __future__ import annotations

import math
import os
import time
from dataclasses import dataclass
from typing import Optional, Tuple

try:
    from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST
except Exception:  # pragma: no cover
    Counter = Histogram = None  # type: ignore
    generate_latest = None  # type: ignore
    CONTENT_TYPE_LATEST = "text/plain; version=0.0.4"  # type: ignore


_METRICS_ENABLED = Counter is not None

if _METRICS_ENABLED:
    HTTP_REQUESTS_TOTAL = Counter(
        "qc_http_requests_total",
        "Total HTTP requests",
        ["method", "route", "status"],
    )
    HTTP_REQUEST_DURATION_SECONDS = Histogram(
        "qc_http_request_duration_seconds",
        "HTTP request latency in seconds",
        ["method", "route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
    )
    RATE_LIMIT_DENIED_TOTAL = Counter(
        "qc_rate_limit_denied_total",
        "Rate limit denials by scope",
        ["scope", "method", "route"],
    )
    BUDGET_COST_TOTAL = Counter(
        "qc_budget_cost_total",
        "Total budget cost charged",
        ["method", "route"],
    )


_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"})
_UNMATCHED_ROUTE = "__unmatched__"


def metrics_route_label(url_rule: object | None) -> str:
    """Use a router-owned template only; never a literal unmatched URL."""
    try:
        template = getattr(url_rule, "rule", None)
    except Exception:
        return _UNMATCHED_ROUTE
    return template if isinstance(template, str) and template else _UNMATCHED_ROUTE


def _method_label(method: object) -> str:
    candidate = method.upper() if isinstance(method, str) else ""
    return candidate if candidate in _HTTP_METHODS else "OTHER"


def _finite_nonnegative(value: object) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and number >= 0 else None


def metrics_enabled() -> bool:
    return _METRICS_ENABLED


def observe_http(method: str, route: str, status: int, duration_s: float) -> None:
    if not _METRICS_ENABLED:
        return
    method = _method_label(method)
    HTTP_REQUESTS_TOTAL.labels(method, route, str(status)).inc()
    duration = _finite_nonnegative(duration_s)
    if duration is not None:
        HTTP_REQUEST_DURATION_SECONDS.labels(method, route).observe(duration)


def observe_denial(scope: str, method: str, route: str) -> None:
    if not _METRICS_ENABLED:
        return
    RATE_LIMIT_DENIED_TOTAL.labels(scope, _method_label(method), route).inc()


def observe_budget_cost(method: str, route: str, cost: float) -> None:
    if not _METRICS_ENABLED:
        return
    numeric_cost = _finite_nonnegative(cost)
    if numeric_cost is None or numeric_cost == 0:
        return
    BUDGET_COST_TOTAL.labels(_method_label(method), route).inc(numeric_cost)


def render_latest() -> Tuple[bytes, str]:
    if not _METRICS_ENABLED or generate_latest is None:
        return b"", CONTENT_TYPE_LATEST
    return generate_latest(), CONTENT_TYPE_LATEST


def require_metrics_bearer_token(production: bool) -> Optional[str]:
    """Return the production metrics bearer token, failing closed if absent.

    Development keeps the existing unauthenticated local metrics behavior. In
    production, silently treating an unset token as "no auth required" would
    expose operational telemetry, so configuration absence is an error.
    """
    token = (os.environ.get("QC_METRICS_TOKEN") or "").strip()
    if not production:
        return None
    if not token:
        raise RuntimeError("QC_METRICS_TOKEN is required for production metrics access")
    return token


def parse_bearer(auth_header: str) -> Optional[str]:
    if not auth_header:
        return None
    parts = auth_header.strip().split()
    if len(parts) != 2:
        return None
    if parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None
