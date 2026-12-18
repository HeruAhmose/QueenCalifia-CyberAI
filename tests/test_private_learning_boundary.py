"""Defensive checks for closed-by-default shared learning and scoped review."""
from types import SimpleNamespace

import pytest
from flask import Flask

from core.database import get_db, init_db
from backend.modules.identity import engine


def _build_app(tmp_path, monkeypatch):
    from pathlib import Path
    import sys

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "backend"))
    from modules.conversation.routes import conversation_bp
    from modules.identity.routes import identity_bp

    for key in ("QC_NO_AUTH", "QC_SINGLE_OPERATOR_LEARNING", "QC_DATABASE_URL", "DATABASE_URL", "QC_API_KEYS_FILE", "QC_API_KEYS_JSON"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("QC_API_KEY", "test-operator")
    monkeypatch.setenv("QC_ADMIN_KEY", "test-admin")
    db_path = tmp_path / "test.db"
    init_db(db_path)
    application = Flask(__name__)
    application.config["settings"] = SimpleNamespace(db_path=db_path, max_message_chars=1000)
    application.register_blueprint(conversation_bp, url_prefix="/api/chat")
    application.register_blueprint(identity_bp, url_prefix="/api/identity")

    with get_db(db_path) as conn:
        for session, user, topic in (
            ("review-one", "owner", "saffron"),
            ("unreviewed-two", "fixture-user", "charcoal"),
        ):
            conn.execute("INSERT INTO sessions (id,user_id,mode,created_at,updated_at) VALUES (?,?,?,?,?)", (session,user,"research","2026-12-17","2026-12-17"))
            for n in range(3):
                conn.execute("INSERT INTO turns (session_id,role,content,created_at) VALUES (?,?,?,?)", (session,"user",f"{topic} {topic} study-{n}","2026-12-17"))
        conn.execute("INSERT INTO market_snapshots (asset_type,symbol,source,price,quote_ccy,payload_json,created_at) VALUES (?,?,?,?,?,?,?)", ("test","UNRELATED","test",1,"USD","{}","2026-12-17"))
    return application


OPERATOR = {"X-QC-API-Key": "test-operator"}
OWNER = {**OPERATOR, "X-QC-Admin-Key": "test-admin"}


@pytest.mark.parametrize("route,method", [("/api/chat/", "POST"), ("/api/chat/memories", "GET"), ("/api/identity/state", "GET"), ("/api/identity/learning/cycle/run", "POST")])
def test_production_private_surfaces_closed_without_explicit_owner_mode(tmp_path, monkeypatch, route, method):
    app = _build_app(tmp_path, monkeypatch)
    monkeypatch.setenv("QC_PRODUCTION", "1")
    response = app.test_client().open(route, method=method, headers=OWNER)
    assert response.status_code == 503
    assert response.json == {"error": "private_learning_unavailable"}


def test_owner_mode_needs_admin_and_deliberate_session(tmp_path, monkeypatch):
    app = _build_app(tmp_path, monkeypatch)
    monkeypatch.setenv("QC_PRODUCTION", "1")
    monkeypatch.setenv("QC_SINGLE_OPERATOR_LEARNING", "1")
    client = app.test_client()
    assert client.get("/api/identity/state", headers=OPERATOR).status_code == 403
    assert client.get("/api/chat/memories", headers=OPERATOR).status_code == 403
    route = "/api/identity/learning/cycle/run"
    assert client.post(route, headers=OWNER).json == {"error":"reviewed_session_required"}
    assert client.post(route, headers=OWNER, json={"session_id": ""}).status_code == 400
    assert client.post(route, headers=OWNER, data="{", content_type="application/json").status_code == 400
    assert client.post(route, headers=OWNER, json={"session_id":"not-found"}).status_code == 404


def test_one_reviewed_session_informs_pending_memory_without_ambient_ingestion(tmp_path, monkeypatch):
    app = _build_app(tmp_path, monkeypatch)
    monkeypatch.setenv("QC_PRODUCTION", "1")
    monkeypatch.setenv("QC_SINGLE_OPERATOR_LEARNING", "1")
    client = app.test_client()
    assert client.get("/api/identity/state", headers=OWNER).json["pending_items"] == 0
    r = client.post("/api/identity/learning/cycle/run", headers=OWNER, json={"session_id":"review-one"})
    assert r.status_code == 200
    assert r.json["scope"] == "reviewed_session"
    assert r.json["sensed"] == {"conversation_turns":3,"market_snapshots":0,"forecast_runs":0,"audit_events":0}
    items = client.get("/api/identity/memory/pending", headers=OWNER).json["items"]
    assert len(items) == 1 and "saffron" in items[0]["content"]
    assert "charcoal" not in items[0]["content"]
    reflections = client.get("/api/identity/reflections/pending", headers=OWNER).json["items"]
    assert "saffron" not in reflections[0]["content"]
    state = client.get("/api/identity/state", headers=OWNER).json
    assert state["memory_lanes"]["personal"] == 0


def test_production_background_learning_leaves_reviewed_queue_untouched(tmp_path, monkeypatch):
    app = _build_app(tmp_path, monkeypatch)
    monkeypatch.setenv("QC_PRODUCTION", "1")
    monkeypatch.setenv("QC_SINGLE_OPERATOR_LEARNING", "1")
    monkeypatch.setenv("QC_AUTO_LEARNING_ENABLED", "1")
    db = app.config["settings"].db_path
    assert engine.run_learning_cycle_if_due(db)["reason"] == "reviewed_session_required"
    assert engine.run_learning_cycle(db)["ok"] is False
    assert not engine.list_pending(db)


def test_local_lab_chat_and_manual_learning_still_available(tmp_path, monkeypatch):
    app = _build_app(tmp_path, monkeypatch)
    monkeypatch.setenv("QC_PRODUCTION", "0")
    client = app.test_client()
    assert client.get("/api/chat/memories").status_code == 401
    assert client.get("/api/chat/memories", headers=OPERATOR).status_code == 200
    assert client.get("/api/identity/state", headers=OPERATOR).json["pending_items"] == 0
    r = client.post("/api/identity/learning/cycle/run", headers=OWNER, json={"session_id":"review-one"})
    assert r.status_code == 200
    assert r.json["generated"]["proposals"] == 1


def test_revoking_owner_mode_hides_persisted_queue_without_mutating_it(tmp_path, monkeypatch):
    app = _build_app(tmp_path, monkeypatch)
    monkeypatch.setenv("QC_PRODUCTION", "1")
    monkeypatch.setenv("QC_SINGLE_OPERATOR_LEARNING", "1")
    route = "/api/identity/memory/pending"
    client = app.test_client()
    response = client.post(
        "/api/identity/learning/cycle/run", headers=OWNER,
        json={"session_id": "review-one"},
    )
    assert response.status_code == 200
    queued = client.get(route, headers=OWNER).json["items"]
    assert len(queued) == 1
    assert "saffron" in queued[0]["content"]

    monkeypatch.delenv("QC_SINGLE_OPERATOR_LEARNING")
    denied = app.test_client().get(route, headers=OWNER)
    assert denied.status_code == 503
    assert denied.json == {"error": "private_learning_unavailable"}

    monkeypatch.setenv("QC_SINGLE_OPERATOR_LEARNING", "1")
    assert app.test_client().get(route, headers=OPERATOR).status_code == 403
    assert app.test_client().get(route, headers=OWNER).json["items"] == queued
