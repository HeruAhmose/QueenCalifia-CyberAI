"""Synthetic gateway and mounted blueprint permission contracts.

PostgreSQL is restricted to an independently disposable loopback queen_ci
schema. No actual learning, external inference, market fetch, scanner or
worker is invoked. This tests capabilities, not authenticated user identity.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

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

def state_snapshot(path):
    """Scope: primary application rows and schema, not gateway request logs."""
    data = snapshot(path)
    with database.get_db(path) as connection:
        data["identity_persona_rules"] = [dict(row) for row in connection.execute(
            "SELECT * FROM identity_persona_rules ORDER BY id").fetchall()]
        if connection.dialect == "sqlite":
            tables = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
        else:
            tables = connection.execute(
                "SELECT table_name AS name FROM information_schema.tables WHERE table_schema=current_schema() ORDER BY table_name").fetchall()
        names = [row["name"] for row in tables]
        data["tables"] = names
        for name in ("identity_cycle_gate", "qc_autonomy_lease"):
            if name in names:
                data[name] = [dict(row) for row in connection.execute("SELECT * FROM " + name).fetchall()]
    return data


@pytest.mark.parametrize("enabled", ["0", "1", "unset"])
def test_identity_state_read_only(service, monkeypatch, enabled):
    app, path, dispatch, policy = service
    if policy == "legacy-sqlite":
        pytest.skip("Structured reader/admin test; other tests retain legacy behavior")
    if enabled == "unset":
        monkeypatch.delenv("QC_AUTO_LEARNING_ENABLED", raising=False)
    else:
        monkeypatch.setenv("QC_AUTO_LEARNING_ENABLED", enabled)
    configured = enabled != "0"
    from modules.identity import engine as identity

    # This inert fixture records invocation and makes a fictional pending-row
    # change only if wrongly dispatched while configured. It never invokes
    # the actual proposal cycle, model, scheduler thread or external service.
    def scheduler_probe(*_args):
        dispatch.append("scheduler-probe")
        if configured:
            with database.get_db(path) as connection:
                connection.execute(
                    "INSERT INTO identity_reflections (content,source,status,created_at) VALUES (?,?,'pending',?)",
                    ("Fictional scheduler dispatch marker", "fixture", database.utc_now()))
        return {"fixture": True}
    monkeypatch.setattr(identity, "run_learning_cycle_if_due", scheduler_probe)

    with database.get_db(path) as connection:
        now = database.utc_now()
        connection.execute("INSERT INTO identity_persona_rules (rule_text,status,created_at) VALUES (?,'approved',?)",
                           ("Fictional existing approved rule", now))
        connection.execute("INSERT INTO identity_self_notes (note_text,status,created_at) VALUES (?,'approved',?)",
                           ("Fictional existing approved note", now))
        connection.execute("INSERT INTO identity_reflections (content,source,status,created_at) VALUES (?,?,'pending',?)",
                           ("Fictional existing draft", "fixture", now))
    baseline = state_snapshot(path)
    def get(name):
        with app.test_client() as client:
            return client.get("/api/identity/state", headers=headers(name))
    first = [get("read"), get("admin"), get("read"), get("admin")]
    observed = [(r.status_code, r.json.get("pending_items")) for r in first]
    assert dispatch == [], (enabled, observed, dispatch, state_snapshot(path) == baseline)
    assert state_snapshot(path) == baseline
    for response in first:
        assert response.status_code == 200
        state = response.json
        assert state["approved_rules_count"] == 1 and state["approved_notes_count"] == 1
        assert state["latest_approved_note"]["note_text"] == "Fictional existing approved note"
        assert state["pending_items"] == 1
        assert state["learning_enabled"] is configured
        assert state["automatic_proposal_cycle_configured"] is configured
        assert state["learning_runtime_verified"] is False
        assert state["state_read_triggers_cycle"] is False

    # A new independent fixture write must be seen on the next read, not a
    # stale cached dashboard state. No scheduler should run to refresh it.
    with database.get_db(path) as connection:
        connection.execute("INSERT INTO identity_self_notes (note_text,status,created_at) VALUES (?,'pending',?)",
                           ("Fictional newly pending note", database.utc_now()))
    current = state_snapshot(path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        responses = list(pool.map(get, ["read", "admin"] * 3))
    assert all(r.status_code == 200 and r.json["pending_items"] == 2 for r in responses)
    assert dispatch == [] and state_snapshot(path) == current

    # Fail the actual final persona SELECT after the other real state queries.
    # Preserve the actual getter and route, then verify the error response
    # neither dispatches a cycle nor publishes a stale successful projection.
    original_execute = database.DatabaseConnection.execute
    def failed_state_query(connection, sql, params=()):
        if "SELECT note_text, created_at FROM identity_self_notes" in sql:
            raise RuntimeError("fictional state read error must not leak")
        return original_execute(connection, sql, params)
    app.testing = False
    with monkeypatch.context() as patch:
        patch.setattr(database.DatabaseConnection, "execute", failed_state_query)
        failed = get("read")
    assert failed.status_code == 500 and failed.json == {"error": "internal server error"}
    assert dispatch == [] and state_snapshot(path) == current

    # The separate admin POST retains its existing admission behavior and
    # only dispatches the inert manual stub already installed by the fixture.
    client = app.test_client()
    assert client.post("/api/identity/learning/cycle/run", headers=headers("read"), json={}).status_code == 403
    assert dispatch == []
    assert client.post("/api/identity/learning/cycle/run", headers=headers("admin"), json={}).status_code == 200
    assert dispatch == ["manual"] and state_snapshot(path) == current


def test_identity_state_credential_grant_changes_between_reads(service, monkeypatch):
    app, path, dispatch, policy = service
    if policy == "legacy-sqlite":
        pytest.skip("Structured credential mutation authority is separate from legacy")
    monkeypatch.setenv("QC_AUTO_LEARNING_ENABLED", "1")
    data = key_document()
    baseline = state_snapshot(path)

    # Only the synthetic authority changes. Keep the same credential and role;
    # no caller-supplied role or new principal binding is inferred.
    def update_grant(name, permissions, *, revoked=False):
        key_hash = api_key_fingerprint(KEYS[name], PEPPER)
        if policy == "postgresql":
            with database.get_db(path) as connection:
                changed = connection.execute(
                    "UPDATE qc_api_keys SET permissions_json=?, revoked=? WHERE key_hash=?",
                    (json.dumps(permissions), int(revoked), key_hash))
                assert changed.rowcount == 1
                row = connection.execute(
                    "SELECT role,permissions_json,revoked FROM qc_api_keys WHERE key_hash=?",
                    (key_hash,)).fetchone()
                assert row["role"] == PERMISSIONS[name][0]
                assert json.loads(row["permissions_json"]) == permissions
                assert bool(row["revoked"]) is revoked
        else:
            item = next(item for item in data["keys"] if item["key_hash"] == key_hash)
            assert item["role"] == PERMISSIONS[name][0]
            item["permissions"] = permissions
            item["revoked"] = revoked
            monkeypatch.setenv("QC_API_KEYS_JSON", json.dumps(data))

    with app.test_client() as client:
        def state(name, expected):
            response = client.get("/api/identity/state", headers=headers(name))
            assert response.status_code == expected, (policy, name, response.json)
            if expected == 200:
                assert response.json["automatic_proposal_cycle_configured"] is True
                assert response.json["learning_runtime_verified"] is False
                assert response.json["state_read_triggers_cycle"] is False
            assert dispatch == [] and state_snapshot(path) == baseline

        state("read", 200)
        state("execute", 403)
        # The initial reader still may not mutate chat despite its "admin"
        # role label. This is an actually denied valid synthetic chat body.
        method, route, payload, _ = requests_for("fictional-grant-session")[0]
        assert call(client, method, route, payload, headers("read")).status_code == 403
        assert dispatch == [] and state_snapshot(path) == baseline

        # Downgrade the same reader between requests. The independent route
        # check must deny even if the local gateway retained an older grant.
        update_grant("read", ["write"])
        state("read", 403)
        update_grant("read", ["read"])
        state("read", 200)

        # Only the current shared PostgreSQL authority can admit a newly
        # granted read capability immediately. In the local JSON case the
        # existing gateway's cached execute-only grant still denies.
        update_grant("execute", ["read"])
        state("execute", 200 if policy == "postgresql" else 403)
        state("read", 200)

        # A later route-side write grant cannot broaden an older gateway
        # reader grant. For PostgreSQL both checks now see read+write; malformed
        # chat is then rejected by the body validator, not executed.
        update_grant("read", ["read", "write"])
        state("read", 200)
        invalid = client.post("/api/chat/", headers=headers("read"), json={"message": None})
        assert invalid.status_code == (400 if policy == "postgresql" else 403)
        assert dispatch == [] and state_snapshot(path) == baseline

        # Revoke the same credential; stale legacy fallback in production
        # cannot restore its authorization. The local JSON case has no legacy
        # fallback configured, preserving ordinary local auth semantics.
        update_grant("read", ["read", "write"], revoked=True)
        if policy == "postgresql":
            monkeypatch.setenv("QC_API_KEY", KEYS["read"])
        state("read", 401)
        state("admin", 200)
        # PG gateway rejects the revoked key as unauthenticated; the
        # stale local gateway admits to the intact admin decorator, which
        # rejects the missing admin grant as forbidden.
        assert client.post("/api/identity/learning/cycle/run",
                           headers=headers("read"), json={}).status_code == (401 if policy == "postgresql" else 403)
        assert dispatch == []
        assert client.post("/api/identity/learning/cycle/run",
                           headers=headers("admin"), json={}).status_code == 200
        assert dispatch == ["manual"] and state_snapshot(path) == baseline


@pytest.mark.parametrize("queue_mode", ["local", "queued"])
def test_scan_status_receipt_read_only(service, monkeypatch, tmp_path, queue_mode):
    """Real authenticated status route over inert fictional receipt sources."""
    from copy import deepcopy
    import sys
    from types import ModuleType
    from threading import Lock

    _app, path, identity_dispatch, policy = service
    guard = Lock()
    lookups, learner_dispatch = [], []
    report = {"scan_id": "fictional-completed", "status": "completed",
              "fixture": {"origin": "fictional receipt", "items": []}}
    local_records = {
        "fictional-completed": {"scan_id": "fictional-completed", "status": "completed",
                                "result": deepcopy(report), "error": None},
        "fictional-pending": {"scan_id": "fictional-pending", "status": "queued", "result": None},
        "fictional-failed": {"scan_id": "fictional-failed", "status": "failed",
                             "error": "fictional failure", "result": None},
    }
    original_records = deepcopy(local_records)

    class LocalReceiptReader:
        def get_scan_job(self, scan_id):
            with guard:
                lookups.append(("local", scan_id))
            return deepcopy(local_records.get(scan_id))

    class QueueReceipt:
        def __init__(self, scan_id):
            self.state = {"fictional-completed": "SUCCESS", "fictional-failed": "FAILURE",
                          "fictional-running": "RUNNING", "fictional-started": "STARTED",
                          "fictional-waiting": "WAITING"}.get(scan_id, "PENDING")
            self.result = deepcopy(report) if self.state == "SUCCESS" else "fictional failure" if self.state == "FAILURE" else None
            self.info = {"fixture": "fictional progress metadata"}

        def ready(self):
            return self.state in ("SUCCESS", "FAILURE")

        def successful(self):
            return self.state == "SUCCESS"

        def failed(self):
            return self.state == "FAILURE"

    class QueueReceiptReader:
        def AsyncResult(self, scan_id):
            with guard:
                lookups.append(("queued", scan_id))
            if scan_id == "fictional-completed" and unavailable["value"]:
                raise RuntimeError("fictional receipt authority unavailable")
            return QueueReceipt(scan_id)

    class InertLearnerProbe:
        def learn_from_completed_scan(self, receipt, source):
            # A synthetic marker makes the old forbidden coupling observable.
            # This is not an actual evolution engine, training or scanner.
            with guard:
                learner_dispatch.append((receipt["scan_id"], source))
            with database.get_db(path) as connection:
                connection.execute(
                    "INSERT INTO telemetry_events (category,kind,subject,payload_json,created_at) VALUES (?,?,?,?,?)",
                    ("fixture", "learner-dispatch", "fictional-receipt", json.dumps({"fixture": True}), database.utc_now()))
            return {"fixture": True}

    unavailable = {"value": False}
    fake_celery = ModuleType("celery_app")
    fake_celery.celery_app = QueueReceiptReader()
    monkeypatch.setitem(sys.modules, "celery_app", fake_celery)
    monkeypatch.setenv("QC_USE_CELERY", "1" if queue_mode == "queued" else "0")
    monkeypatch.setenv("QC_ALLOW_LOCAL_SCAN_FALLBACK", "0")

    # Reuse the isolated credential authority and primary database configured
    # by service, but build the actual gateway with receipt-only doubles.
    # Neither reader implements any scanning or enqueue operation.
    app = gateway.create_security_api(None, LocalReceiptReader(), None,
                                      gateway.SecurityConfig(audit_all_requests=False,
                                                             audit_log_file=str(tmp_path / "fixture-status-audit.jsonl")),
                                      evolution_engine=InertLearnerProbe())
    app.testing = True
    reader = ({"X-QC-API-Key": "synthetic-legacy-api"} if policy == "legacy-sqlite" else headers("read"))
    base = "/api/vulns/scan/"
    baseline = state_snapshot(path)
    def get(scan_id, hdr=reader):
        with app.test_client() as client:
            return client.get(base + scan_id, headers=hdr)

    before_lookups = list(lookups)
    assert get("fictional-completed", {}).status_code == 401
    assert get("fictional-completed", {"X-QC-API-Key": "synthetic-unknown"}).status_code == 401
    if policy != "legacy-sqlite":
        assert get("fictional-completed", headers("revoked")).status_code == 401
        for name in ("write", "execute"):
            assert get("fictional-completed", headers(name)).status_code == 403
    assert lookups == before_lookups and learner_dispatch == []
    assert state_snapshot(path) == baseline

    if queue_mode == "local":
        expected = {name: {"success": True, "data": data} for name, data in original_records.items()}
    else:
        expected = {
            "fictional-completed": {"success": True, "data": {"scan_id": "fictional-completed",
               "state": "SUCCESS", "ready": True, "result": report}},
            "fictional-failed": {"success": True, "data": {"scan_id": "fictional-failed",
               "state": "FAILURE", "ready": True, "error": "fictional failure"}},
            "fictional-pending": {"success": True, "data": {"scan_id": "fictional-pending",
               "state": "PENDING", "ready": False}},
        }
        for name, state in (("fictional-running", "RUNNING"), ("fictional-started", "STARTED"),
                            ("fictional-waiting", "WAITING")):
            expected[name] = {"success": True, "data": {"scan_id": name, "state": state, "ready": False,
                                                        "meta": {"fixture": "fictional progress metadata"}}}
    # Both completed status reads must have exactly the same authorized receipt
    # and no dispatch or primary state changes.
    for _ in range(2):
        result = get("fictional-completed")
        assert result.status_code == 200 and result.json == expected["fictional-completed"]
    assert learner_dispatch == [], (queue_mode, learner_dispatch, state_snapshot(path) == baseline)
    assert state_snapshot(path) == baseline

    for name, receipt in expected.items():
        result = get(name)
        assert result.status_code == 200 and result.json == receipt

    unknown = get("fictional-unknown")
    if queue_mode == "local":
        assert unknown.status_code == 404 and unknown.json["error"] == "scan not found"
    else:
        # A queue result backend reports pending for an unknown receipt ID.
        # Do not invent a missing-job decision or a completed result.
        assert unknown.status_code == 200 and unknown.json == {
            "success": True, "data": {"scan_id": "fictional-unknown", "state": "PENDING", "ready": False}}

    names = ["fictional-completed", "fictional-pending", "fictional-failed"] * 2
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(get, names))
    assert all(response.status_code == 200 and response.json == expected[name]
               for name, response in zip(names, results))
    assert learner_dispatch == [] and state_snapshot(path) == baseline

    if queue_mode == "queued":
        # Receipt authority failure retains the existing explicit fallback
        # policy. Both branches still only read status.
        unavailable["value"] = True
        result = get("fictional-completed")
        assert result.status_code == 503 and result.json["error"] == "celery_status_unavailable"
        monkeypatch.setenv("QC_ALLOW_LOCAL_SCAN_FALLBACK", "1")
        result = get("fictional-completed")
        assert result.status_code == 200 and result.json == {"success": True, "data": original_records["fictional-completed"]}

    assert local_records == original_records
    assert learner_dispatch == [] and identity_dispatch == [] and state_snapshot(path) == baseline
