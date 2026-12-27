"""Actual authenticated conversation/identity/approved-context integration, offline."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
from types import SimpleNamespace

from flask import Flask
import pytest
from core.database import get_db, init_db, json_dumps, sha256


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "backend"))
    for key in ("QC_DATABASE_URL", "DATABASE_URL", "QC_API_KEYS_JSON", "QC_API_KEYS_FILE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("QC_PRODUCTION", "0")
    monkeypatch.setenv("QC_NO_AUTH", "0")
    monkeypatch.setenv("QC_API_KEY", "fixture-api-only")
    monkeypatch.setenv("QC_ADMIN_KEY", "fixture-admin-only")
    monkeypatch.setenv("QC_AUTO_LEARNING_ENABLED", "0")
    def blocked(*args, **kwargs):
        raise AssertionError("network prohibited by runtime integration fixture")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    from modules.conversation import engine
    from modules.conversation.approved_context import approved_context_bp
    from modules.conversation.routes import conversation_bp
    from modules.identity.routes import identity_bp
    from modules.training.routes import training_bp
    db = tmp_path / "runtime.db"
    from core import database
    monkeypatch.setattr(database, "_resolve_sqlite_path", lambda _: db)
    init_db(db)
    app = Flask(__name__)
    app.testing = True
    app.config["settings"] = SimpleNamespace(db_path=db, max_message_chars=10000)
    for bp, prefix in [
        (conversation_bp, "/api/chat"),
        (identity_bp, "/api/identity"),
        (approved_context_bp, "/api/identity/approved-context"),
        (training_bp, "/api/training"),
    ]:
        app.register_blueprint(bp, url_prefix=prefix)
    calls = []
    class Reply:
        status_code = 200
        def json(self):
            return {"choices": [{"message": {"content": "Fixture response"}}], "usage": {}}
    def send(method, url, **kwargs):
        assert method == "POST"
        assert url == "http://127.0.0.1:11434/v1/chat/completions"
        calls.append(kwargs["json"])
        return Reply()
    monkeypatch.setattr(engine, "local_request", send)
    return app.test_client(), db, calls

API = {"X-QC-API-Key": "fixture-api-only"}
ADMIN = {**API, "X-QC-Admin-Key": "fixture-admin-only"}

def chat(client, question, session="fixture-1", mode="research"):
    response = client.post("/api/chat/", headers=API, json={"message": question, "session_id":session,"user_id":"fixture-user","mode":mode})
    assert response.status_code == 200, response.get_json()
    return response.get_json()

def seed_fact(db, value=42.5, query="BTC-USD"):
    payload = json_dumps({"source":"coinbase","asset_type":"crypto","symbol":query,"quote_ccy":"USD","price":value,"raw":{"message":"PRIVATE_FIXTURE_NEVER_PROJECT"}})
    now = datetime.now(timezone.utc)
    with get_db(db) as c:
        cur = c.execute("INSERT INTO source_cache(source_id,query_key,data_json,fetched_at,expires_at,hash_sha256) VALUES(?,?,?,?,?,?)",
               ("coinbase",query,payload,(now-timedelta(minutes=2)).isoformat(),(now+timedelta(minutes=10)).isoformat(),sha256(payload)))
        return cur.lastrowid, sha256(payload)

def test_actual_runtime_specialist_arithmetic_and_provenance(runtime):
    client, db, calls = runtime
    result = chat(client, "Calculate 19 multiplied by 37.")
    assert result["engine"] == "local:specialists:arithmetic"
    assert "703" in result["reply"] and result["proof_verified"]
    assert result["inference"]["actual_provider"] == "local_specialists"
    assert calls == []
    with get_db(db) as c:
        turns = c.execute("SELECT role,content FROM turns WHERE session_id=? ORDER BY id", ("fixture-1",)).fetchall()
    assert len(turns) == 2 and turns[-1]["content"] == result["reply"]
    assert client.get("/api/training/specialists").status_code == 401
    catalog = client.get("/api/training/specialists", headers=API).get_json()["specialists"]
    assert len(catalog) == 12 and sum(role["available"] for role in catalog) == 10

def test_reviewed_fact_lookup_revoke_and_provider_context(runtime):
    client, db, calls = runtime
    cid, digest = seed_fact(db)
    path = "/api/identity/approved-context"
    assert client.get(path+"/reviewable?mode=research", headers=API).status_code == 403
    reviewable = client.get(path+"/reviewable?mode=research", headers=ADMIN).get_json()
    assert reviewable["reviewable_facts"][0]["cache_id"] == cid
    assert "PRIVATE_FIXTURE_NEVER_PROJECT" not in str(reviewable)
    body = {"kind":"public_fact","mode":"research","cache_id":cid,"source_digest":digest}
    assert client.post(path+"/review", headers=API, json=body).status_code == 403
    approved = client.post(path+"/review", headers=ADMIN, json=body).get_json()
    repeated = client.post(path+"/review", headers=ADMIN, json=body).get_json()
    assert repeated == approved
    action = client.post(path+"/review", headers=ADMIN, json={"kind":"persona_behavior","mode":"research","behavior":"show_calculation"})
    assert action.status_code == 201
    reviewed = chat(client, "Evidence value: coinbase.BTC-USD.price", session="fixture-2")
    assert reviewed["proof_verified"] and "42.5" in reviewed["reply"]
    assert calls == []
    held = chat(client,"Evidence value: coinbase.BTC-USD.price",session="fixture-3",mode="cyber")
    assert held["proof_verified"] is False
    provider = client.post("/api/identity/provider-status", headers=ADMIN, json={"provider":"ollama","model":"fixture-model"})
    assert provider.status_code == 200
    r = chat(client,"Explain why a pendulum swings differently at different lengths.",session="fixture-4")
    assert r["inference"]["actual_provider"] == "ollama"
    assert len(calls)==1
    prompt = calls[-1]["messages"][0]["content"]
    assert "42.5" in prompt and digest in prompt and "Explain relevant calculations" in prompt
    assert "PRIVATE_FIXTURE_NEVER_PROJECT" not in prompt
    assert client.post(path+f"/{approved['id']}/revoke", headers=ADMIN, json={}).status_code == 200
    r = chat(client,"Evidence value: coinbase.BTC-USD.price",session="fixture-5")
    assert r["proof_verified"] is False and "42.5" not in r["reply"]
    assert len(calls)==1
    r = chat(client,"Explain why a pendulum swings differently at different lengths.",session="fixture-6")
    assert len(calls)==2 and digest not in calls[-1]["messages"][0]["content"]

def test_no_resurrection_after_repeated_or_changed_fact_review(runtime):
    client,db,_=runtime
    cid,digest=seed_fact(db)
    path="/api/identity/approved-context"
    body={"kind":"public_fact","mode":"research","cache_id":cid,"source_digest":digest}
    old=client.post(path+"/review",headers=ADMIN,json=body).get_json()
    assert client.post(path+"/review",headers=ADMIN,json=body).get_json()==old
    new_id,new_digest=seed_fact(db,value=43.0)
    new={**body,"cache_id":new_id,"source_digest":new_digest}
    assert client.post(path+"/review",headers=ADMIN,json=new).status_code==400
    assert client.post(path+f"/{old['id']}/revoke",headers=ADMIN,json={}).status_code==200
    new_review=client.post(path+"/review",headers=ADMIN,json=new)
    assert new_review.status_code==201
    assert client.post(path+f"/{new_review.get_json()['id']}/revoke",headers=ADMIN,json={}).status_code==200
    r=chat(client,"Evidence value: coinbase.BTC-USD.price",session="fixture-7")
    assert r["proof_verified"] is False
