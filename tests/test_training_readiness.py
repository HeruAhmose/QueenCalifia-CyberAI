"""Tests for advanced training readiness engine and catalog."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from backend.modules.training.readiness_engine import (
    build_capabilities_catalog,
    collect_route_hits,
    run_readiness_checks,
)


def _fake_rule(path: str):
    m = MagicMock()
    m.rule = path
    return m


def test_capabilities_catalog_nonempty():
    cat = build_capabilities_catalog()
    assert len(cat) >= 6
    ids = {c["id"] for c in cat}
    assert "cyber_chat" in ids
    assert "vulnerability_engine" in ids
    assert "post_quantum_readiness" in ids


def test_collect_route_hits_detects_core_routes():
    app = MagicMock()
    app.url_map.iter_rules.return_value = [
        _fake_rule("/api/chat/"),
        _fake_rule("/api/vulns/scan"),
        _fake_rule("/api/market/sources"),
        _fake_rule("/api/identity/state"),
        _fake_rule("/healthz"),
        _fake_rule("/readyz"),
        _fake_rule("/api/v1/telemetry/summary"),
        _fake_rule("/api/v1/predictor/status"),
        _fake_rule("/api/v1/evolution/status"),
    ]
    hits = collect_route_hits(app)
    assert hits["api_chat"] is True
    assert hits["api_vulns_scan"] is True
    assert hits["healthz"] is True


def test_run_readiness_with_mount_errors_not_ready():
    app = MagicMock()
    app.url_map.iter_rules.return_value = [_fake_rule("/api/chat/")]
    app.config = {"qc_mount_debug": {"errors": ["import failed"]}}
    out = run_readiness_checks(app)
    assert out["ready_for_advanced_training"] is False
    assert any(c["id"] == "dashboard_blueprints" and not c["ok"] for c in out["checks"])


def test_run_readiness_structure():
    app = MagicMock()
    app.url_map.iter_rules.return_value = [
        _fake_rule("/api/chat/"),
        _fake_rule("/api/vulns/scan"),
        _fake_rule("/api/market/sources"),
        _fake_rule("/api/identity/state"),
        _fake_rule("/healthz"),
        _fake_rule("/readyz"),
        _fake_rule("/api/v1/telemetry/summary"),
        _fake_rule("/api/v1/predictor/status"),
        _fake_rule("/api/v1/evolution/status"),
    ]
    app.config = {"qc_mount_debug": {"errors": []}}
    out = run_readiness_checks(app)
    assert "checks" in out
    assert "capabilities_catalog" in out
    assert out["schema_version"] == 1


@pytest.mark.parametrize("declared,expected", [(True, True), (False, False), (None, False), ("yes", False)])
def test_quantum_check_needs_a_qualified_vault_not_just_a_route(declared, expected):
    app = MagicMock()
    app.url_map.iter_rules.return_value = [_fake_rule("/api/v1/quantum/readiness")]
    app.config = {"qc_mount_debug": {"errors": []}}
    if declared is not None:
        app.config["qc_quantum_vault_qualified"] = declared
    check = next(c for c in run_readiness_checks(app)["checks"] if c["id"] == "routes_quantum_readiness")
    assert check["ok"] is expected
    assert check["routes"] == {"api_quantum_readiness": True}


def test_quantum_check_matches_what_the_gateway_actually_answers(monkeypatch):
    """The readiness verdict and the live endpoint must not disagree."""
    from api.gateway import SecurityConfig, create_security_api
    from tests.conftest import DummyMesh, DummyVuln

    monkeypatch.setenv("QC_NO_AUTH", "1")
    app = create_security_api(DummyMesh(), DummyVuln(), MagicMock(), SecurityConfig(require_api_key=False))
    response = app.test_client().get("/api/v1/quantum/readiness")
    check = next(c for c in run_readiness_checks(app)["checks"] if c["id"] == "routes_quantum_readiness")
    assert check["routes"] == {"api_quantum_readiness": True}
    assert check["ok"] is (response.status_code == 200)
