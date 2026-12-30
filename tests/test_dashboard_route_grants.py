"""Synthetic gateway and mounted blueprint permission contracts.

PostgreSQL is restricted to an independently disposable loopback queen_ci
schema. No actual learning, external inference, market fetch, scanner or
worker is invoked. This tests capabilities, not authenticated user identity.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit, urlunsplit
import uuid

from flask import Flask, g, jsonify
import pytest

from api import gateway
from core import auth, database
from core.api_key_crypto import API_KEY_HASH_SCHEME, API_KEY_STORE_VERSION, api_key_fingerprint

PEPPER = "synthetic-grant-pepper"
KEYS = {name: "synthetic-grant-" + name for name in ("read", "write", "both", "admin", "revoked", "malformed", "execute")}
PERMISSIONS = {
    # Roles are deliberately different from actual capabilities.
    "read": ("admin", ["read"]),
    "write": ("reader", ["write"]),
    "both": ("reader", ["read", "write"]),
    "admin": ("admin", ["read", "write", "execute", "admin"]),
    "revoked": ("admin", ["read", "write", "admin"]),
    "malformed": ("analyst", ["read", "write", 123]),
    "execute": ("analyst", ["execute"]),
}
TABLES = ("sessions", "turns", "memories", "conversation_memory_assertions",
          "portfolio_scenarios", "forecast_runs", "audit_log", "telemetry_events",
          "identity_proposals", "identity_reflections", "identity_self_notes")


def key_document():
    return {"version": API_KEY_STORE_VERSION, "hash_scheme": API_KEY_HASH_SCHEME,
            "keys": [{"key_hash": api_key_fingerprint(KEYS[name], PEPPER), "role": role,
                      "permissions": permissions, "rate_limit": 240, "revoked": name == "revoked"}
                     for name, (role, permissions) in PERMISSIONS.items()]}


def snapshot(path):
    with database.get_db(path) as connection:
        return {table: [dict(row) for row in connection.execute(
            "SELECT * FROM " + table + " ORDER BY id").fetchall()] for table in TABLES}


def blockers(monkeypatch):
    def blocked(*_args, **_kwargs):
        raise AssertionError("No external network, inference or actual learning permitted")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "backend"))
    from modules.conversation import engine
    from modules.identity import engine as identity
    monkeypatch.setattr(engine, "_call_external_llm", blocked)
    monkeypatch.setattr(engine, "resolve_inference_route",
                        lambda *_a, **_k: engine._symbolic_route("fixture", None, "local fixture"))
    return identity


@pytest.fixture(params=["sqlite", "postgresql", "legacy-sqlite"])
def service(request, monkeypatch, tmp_path):
    for name in ("QC_DATABASE_URL", "DATABASE_URL", "QC_DB_PATH", "QC_API_KEYS_JSON",
                 "QC_API_KEYS_FILE", "QC_API_KEY", "QC_ADMIN_KEY", "QC_REDIS_URL",
                 "QC_REVIEWED_RELATION_BUNDLE", "QC_REVIEWED_RELATION_SHA256",
                 "QC_FORCE_REDIS_BUDGET", "QC_REQUIRE_REDIS", "QC_FORCE_REDIS_RATE_LIMIT"):
        monkeypatch.delenv(name, raising=False)
    for name, value in {"QC_NO_AUTH": "0", "QC_PRODUCTION": "0", "QC_API_KEY_PEPPER": PEPPER,
                        "QC_AUDIT_HMAC_KEY": "synthetic-grant-audit", "QC_AUTO_LEARNING_ENABLED": "0",
                        "QC_BUDGET_ENABLED": "0", "QC_API_KEYS_FILE": str(tmp_path / "absent.json")}.items():
        monkeypatch.setenv(name, value)
    if request.param == "legacy-sqlite":
        monkeypatch.setenv("QC_API_KEY", "synthetic-legacy-api")
        monkeypatch.setenv("QC_ADMIN_KEY", "synthetic-legacy-admin")
    else:
        monkeypatch.setenv("QC_API_KEYS_JSON", json.dumps(key_document()))
    path = tmp_path / "grant.sqlite"
    monkeypatch.setattr(database, "_resolve_sqlite_path", lambda _: path)
    schema = None
    if request.param == "postgresql":
        raw = os.getenv("QC_TEST_POSTGRES_URL", "").strip()
        url = urlsplit(raw)
        if (url.scheme not in {"postgresql", "postgres"} or
                url.hostname not in {"127.0.0.1", "localhost", "::1"} or url.path != "/queen_ci"):
            pytest.skip("Only disposable loopback PostgreSQL queen_ci is permitted")
        import psycopg
        from psycopg import sql
        from core.externalized_artifacts import PostgresAPIKeyStore, PostgresAuditLog
        schema = "qc_grant_fixture_" + uuid.uuid4().hex
        with psycopg.connect(raw) as connection:
            connection.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        # Only the fresh schema is authorized; override test URL query options.
        scoped = urlunsplit((url.scheme, url.netloc, url.path,
                             urlencode({"options": "-csearch_path=" + schema}), ""))
        monkeypatch.setenv("QC_DATABASE_URL", scoped)
        monkeypatch.setenv("QC_PRODUCTION", "1")
        monkeypatch.setattr(gateway, "APIKeyStore", PostgresAPIKeyStore)
        monkeypatch.setattr(gateway, "AuditLog", PostgresAuditLog)
    try:
        identity = blockers(monkeypatch)
        dispatch = []
        monkeypatch.setattr(identity, "run_learning_cycle",
                            lambda *_a: dispatch.append("manual") or {"fixture": True})
        monkeypatch.setattr(identity, "run_learning_cycle_if_due",
                            lambda *_a: dispatch.append("scheduler-stub") or {"skipped": True})
        monkeypatch.setattr(identity, "get_persona_state", lambda *_a: {"fixture": True})
        database.init_db(path)
        from modules.conversation.routes import conversation_bp
        from modules.forecast.routes import forecast_bp
        from modules.identity.routes import identity_bp
        from modules.market.routes import market_bp
        from modules.training.routes import training_bp
        app = gateway.create_security_api(None, None, None, gateway.SecurityConfig(
            audit_all_requests=False, audit_log_file=str(tmp_path / "gateway-audit.jsonl")))
        app.testing = True
        app.config["settings"] = SimpleNamespace(db_path=path, max_message_chars=8192, enable_trading=False)
        for blueprint, prefix in ((conversation_bp, "/api/chat"), (forecast_bp, "/api/forecast"),
                                  (identity_bp, "/api/identity"), (market_bp, "/api/market"),
                                  (training_bp, "/api/training")):
            app.register_blueprint(blueprint, url_prefix=prefix)
        yield app, path, dispatch, request.param
    finally:
        if schema:
            with psycopg.connect(raw) as connection:
                connection.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def headers(name):
    return {"X-QC-API-Key": KEYS[name]} if name in KEYS else {}


def requests_for(subject):
    return [
        ("POST", "/api/chat/", {"user_id": subject, "session_id": subject, "mode": "cyber",
                                 "message": "Remember this: my primary SIEM is Fictional-Slate."}, {"read", "write"}),
        ("POST", "/api/forecast/run", {"user_id": subject, "run_type": "regime_detection",
                                       "input": {"prices": [1.0, 2.0, 3.0], "window": 2}}, {"read", "write"}),
        ("POST", "/api/forecast/portfolio/create", {"user_id": subject, "name": "Fictional paper",
                                                    "holdings": {"FICTITIOUS": 10.0}}, {"write"}),
        ("GET", "/api/chat/memories", {"user_id": subject}, {"read"}),
        ("GET", "/api/forecast/portfolio/list", {"user_id": subject}, {"read"}),
        ("POST", "/api/forecast/portfolio/risk", {"holdings": {"FICTITIOUS": 10.0}}, {"read"}),
        ("POST", "/api/forecast/portfolio/analyze", {"holdings": [{"asset_type": "fictional", "symbol": "FICTITIOUS",
                                                                      "units": 1, "latest_price": 10}]}, {"read"}),
        ("GET", "/api/identity/state", {}, {"read"}),
        ("GET", "/api/identity/memory/pending", {}, {"read"}),
        ("GET", "/api/training/specialists", {}, {"read"}),
    ]


def call(client, method, route, payload, hdr):
    if method == "POST":
        return client.post(route, json=payload, headers=hdr)
    return client.get(route, query_string=payload, headers=hdr)


def test_gateway_structured_capabilities_and_denied_writes(service):
    app, path, dispatch, policy = service
    if policy == "legacy-sqlite":
        pytest.skip("Structured capability matrix separate from legacy")
    with app.test_client() as client:
        for name in (*KEYS, "anonymous"):
            current = set(PERMISSIONS[name][1]) if name in PERMISSIONS else set()
            for method, route, payload, required in requests_for("fictional-" + name):
                before = snapshot(path)
                prior_dispatch = list(dispatch)
                response = call(client, method, route, payload, headers(name))
                expected = (401 if name in {"revoked", "anonymous"} else
                            403 if name == "malformed" or not required <= current else 200)
                assert response.status_code == expected, (name, method, route, response.json)
                if expected != 200:
                    assert snapshot(path) == before, (name, route)
                    assert dispatch == prior_dispatch, (name, route)
            before = snapshot(path)
            count = dispatch.count("manual")
            response = client.post("/api/identity/learning/cycle/run", headers=headers(name), json={})
            expected = 200 if name == "admin" else 401 if name in {"anonymous", "revoked"} else 403
            assert response.status_code == expected
            assert dispatch.count("manual") == count + (name == "admin")
            assert snapshot(path) == before  # no actual learning (even admin)
    final = snapshot(path)
    assert len(final["sessions"]) == 2 and len(final["turns"]) == 4
    assert len(final["conversation_memory_assertions"]) == 2
    assert len(final["forecast_runs"]) == 2 and len(final["portfolio_scenarios"]) == 3
    assert not final["identity_proposals"] and not final["identity_reflections"] and not final["identity_self_notes"]


def test_legacy_ordinary_and_separate_admin_headers(service):
    app, path, dispatch, policy = service
    if policy != "legacy-sqlite":
        pytest.skip("Legacy local route behavior is separate from structured PG seeding")
    cases = {
        "ordinary": ({"X-QC-API-Key": "synthetic-legacy-api"}, 200, 403),
        "admin-key-alone": ({"X-QC-API-Key": "synthetic-legacy-admin"}, 401, 403),
        "ordinary-plus-admin": ({"X-QC-API-Key": "synthetic-legacy-api",
                                  "X-QC-Admin-Key": "synthetic-legacy-admin"}, 200, 200),
        "admin-header-alone": ({"X-QC-Admin-Key": "synthetic-legacy-admin"}, 401, 401),
        "anonymous": ({}, 401, 401),
    }
    with app.test_client() as client:
        for name, (hdr, expected, admin_status) in cases.items():
            for method, route, payload, _required in requests_for("fictional-" + name):
                before = snapshot(path)
                r = call(client, method, route, payload, hdr)
                assert r.status_code == expected, (name, route, r.json)
                if expected != 200:
                    assert snapshot(path) == before
            before = snapshot(path)
            count = dispatch.count("manual")
            assert client.post("/api/identity/learning/cycle/run", headers=hdr, json={}).status_code == admin_status
            assert dispatch.count("manual") == count + (admin_status == 200)
            assert snapshot(path) == before


def test_gateway_grant_intersection_denies_stale_replica(service, monkeypatch):
    app, path, _dispatch, policy = service
    if policy == "legacy-sqlite":
        pytest.skip("No structured replica in legacy")
    # The gateway's grant cannot be broadened by the later route lookup.
    if policy == "postgresql":
        # Revocation in production authority must not fall through to a matching
        # legacy or stale JSON key. The gateway sees revocation immediately.
        monkeypatch.setenv("QC_API_KEY", KEYS["both"])
        with database.get_db(path) as connection:
            connection.execute("UPDATE qc_api_keys SET revoked=1 WHERE key_hash=?",
                               (api_key_fingerprint(KEYS["both"], PEPPER),))
        name, status = "both", 401
    else:
        data = key_document()
        item = next(x for x in data["keys"] if x["key_hash"] == api_key_fingerprint(KEYS["read"], PEPPER))
        item["permissions"] = ["read", "write"]
        monkeypatch.setenv("QC_API_KEYS_JSON", json.dumps(data))
        name, status = "read", 403
    before = snapshot(path)
    method, route, payload, _ = requests_for("fictional-stale")[0]
    assert call(app.test_client(), method, route, payload, headers(name)).status_code == status
    assert snapshot(path) == before


def test_standalone_blueprint_permissions_and_gateway_context(monkeypatch):
    monkeypatch.setenv("QC_NO_AUTH", "0")
    monkeypatch.setenv("QC_PRODUCTION", "0")
    monkeypatch.setenv("QC_API_KEY_PEPPER", PEPPER)
    monkeypatch.setenv("QC_API_KEYS_JSON", json.dumps(key_document()))
    for name in ("QC_DATABASE_URL", "DATABASE_URL", "QC_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    app = Flask(__name__)
    @app.get("/fixture")
    @auth.require_api_permissions("read", "write")
    def fixture():
        return jsonify({"passed": True})
    assert app.test_client().get("/fixture", headers=headers("both")).status_code == 200
    assert app.test_client().get("/fixture", headers=headers("read")).status_code == 403
    assert app.test_client().get("/fixture", headers=headers("malformed")).status_code == 403
    with app.test_request_context("/fixture", headers=headers("both")):
        g.principal = {"role": "admin", "permissions": ["read"]}
        assert app.view_functions["fixture"]()[1] == 403
    with app.test_request_context("/fixture", headers=headers("both")):
        g.principal = {"role": "admin", "permissions": "read write"}
        assert app.view_functions["fixture"]()[1] == 403
    with app.test_request_context("/fixture", headers=headers("both")):
        g.principal = {"role": "reader", "permissions": ["read", "write"]}
        assert app.view_functions["fixture"]().get_json() == {"passed": True}


def test_other_documented_reader_routes_deny_nonread_grant(service):
    app, path, dispatch, policy = service
    if policy == "legacy-sqlite":
        pytest.skip("Legacy ordinary API already grants read")
    # Some of these would fetch providers or perform readiness checks if
    # admitted. The unauthorized request must never enter those functions.
    routes = [
        "/api/market/snapshot?asset_type=crypto&symbol=FICTITIOUS",
        "/api/market/fred/FICTITIOUS",
        "/api/market/nasdaq/FICTITIOUS",
        "/api/market/sources",
        "/api/identity/reflections/pending",
        "/api/identity/rules/pending",
        "/api/identity/rules/approved",
        "/api/identity/self-notes/pending",
        "/api/identity/provider-status",
        "/api/identity/ollama/health",
        "/api/identity/ollama/models",
        "/api/identity/missions",
        "/api/identity/missions/1",
        "/api/training/readiness",
    ]
    before = snapshot(path)
    with app.test_client() as client:
        for route in routes:
            response = client.get(route, headers=headers("write"))
            assert response.status_code == 403, (route, response.json)
    assert snapshot(path) == before and dispatch == []


def test_supported_route_import_uses_canonical_gateway_authority(monkeypatch):
    root = Path(__file__).resolve().parents[1]
    # The documented backend/app.py startup inserts the repo root before
    # importing root WSGI + mounted dashboard blueprints. Do not start that
    # full app here (it composes engines); verify the exact canonical import
    # exercised by our actual gateway/blueprint fixture instead.
    assert Path(auth.__file__).resolve() == root / "core" / "auth.py"
    assert gateway.require_admin is auth.require_admin
    monkeypatch.syspath_prepend(str(root / "backend"))
    from modules.conversation import routes as conversation_routes
    from modules.forecast import routes as forecast_routes
    from modules.market import routes as market_routes
    from modules.identity import routes as identity_routes
    from modules.training import routes as training_routes
    for module in (conversation_routes, forecast_routes, market_routes, identity_routes, training_routes):
        assert module.require_api_permissions is auth.require_api_permissions
