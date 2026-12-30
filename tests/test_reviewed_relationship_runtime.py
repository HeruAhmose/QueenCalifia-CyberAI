"""Read-only relation proof entrypoint and source boundary tests, no live provider."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace
import json
import socket

import pytest
from flask import Flask
import core.database as database
from core.database import init_db
from modules.conversation import engine, reviewed_relationships
from modules.conversation.routes import conversation_bp
from modules.conversation.approved_context import approved_context_bp
from modules.conversation.reviewed_relationships import (
    load_reviewed_relationships, verify_semantic_proposal,
)


def make_record(n, subject, relation, obj):
    body = f"{subject} {relation.replace('_', ' ')} {obj}."
    now = datetime.now(timezone.utc)
    return {"record_id": f"r{n}", "source_id": f"source{n}",
            "subject": subject, "relation": relation, "object": obj,
            "source_url": f"https://example.invalid/fixture/{n}", "source_text": body,
            "source_sha256": sha256(body.encode()).hexdigest(),
            "evidence_start": 0, "evidence_end": len(body),
            "reviewed_by": "synthetic-reviewer", "reviewed_at": (now-timedelta(minutes=1)).isoformat(),
            "expires_at": (now+timedelta(minutes=10)).isoformat(),
            "approved": True, "scope": "public_nonpersonal"}


@pytest.fixture
def service(tmp_path, monkeypatch):
    def blocked(*a, **k):
        raise AssertionError("unexpected network")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    for k in ("QC_DATABASE_URL","DATABASE_URL","QC_API_KEYS_JSON","QC_API_KEYS_FILE","QC_REVIEWED_RELATION_BUNDLE","QC_REVIEWED_RELATION_SHA256"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("QC_NO_AUTH", "0")
    monkeypatch.setenv("QC_PRODUCTION", "0")
    monkeypatch.setenv("QC_API_KEY", "synthetic-user")
    monkeypatch.setenv("QC_ADMIN_KEY", "synthetic-admin")
    monkeypatch.setattr(engine, "LLM_URL", "")
    monkeypatch.setattr(engine, "_call_external_llm", blocked)
    path = tmp_path/"runtime.sqlite"
    monkeypatch.setattr(database, "_resolve_sqlite_path", lambda _: path)
    init_db(path)
    app = Flask(__name__)
    app.testing = True
    app.config["settings"] = SimpleNamespace(db_path=path, max_message_chars=8192)
    app.register_blueprint(conversation_bp, url_prefix="/chat")
    app.register_blueprint(approved_context_bp, url_prefix="/approved")
    records = [make_record(1,"Atlas Building","located_in","Azure City"),
               make_record(2,"Azure City","located_in","Ember Region"),
               make_record(3,"Ember Region","part_of","Fictional Union")]
    bundle = tmp_path/"source.json"
    original_path = reviewed_relationships._bundle_path
    assert original_path(str(bundle)) is None
    assert original_path("../../untrusted.json") is None
    assert str(original_path("/var/data/qc-reviewed-relations.json")) == "/var/data/qc-reviewed-relations.json"
    monkeypatch.setattr(reviewed_relationships, "_bundle_path", lambda selected: bundle if selected == "data/qc-reviewed-relations.json" else None)
    def bind(rows=records, *, mode="research", approve=True):
        doc = {"schema":"qc-reviewed-relations-v1","mode":mode,"records":rows}
        raw = json.dumps(doc).encode()
        bundle.write_bytes(raw)
        monkeypatch.setenv("QC_REVIEWED_RELATION_BUNDLE","data/qc-reviewed-relations.json")
        digest = sha256(raw).hexdigest()
        monkeypatch.setenv("QC_REVIEWED_RELATION_SHA256",digest)
        if approve:
            for row in rows:
                response = app.test_client().post("/approved/review",
                    headers={"X-QC-Admin-Key":"synthetic-admin"},
                    json={"kind":"public_relation","mode":mode,"record_id":row["record_id"],"bundle_sha256":digest})
                assert response.status_code in (201,400), response.json
        return digest
    def chat(message, mode="research", **extra):
        payload = {"message":message,"mode":mode,**extra}
        r = app.test_client().post("/chat/",headers={"X-QC-API-Key":"synthetic-user"},json=payload)
        assert r.status_code==200, r.json
        return r.json
    return bind, chat, records, bundle, path, app.test_client()


def test_real_chat_route_before_after(service):
    bind,chat,records,_,_,_=service
    q="Evidence path: Atlas Building | located_in | located_in | part_of"
    before=chat(q)
    assert not before["proof_verified"]
    bind(approve=False)
    assert not chat(q)["proof_verified"]
    bind()
    after=chat(q)
    assert after["proof_verified"] and after["engine"]=="local:specialists:evidence"
    assert after["proof"]["links"][-1]["object"]=="Fictional Union"
    for link, rec in zip(after["proof"]["links"],records):
        source=link["records"][0]["reviewed_source"]
        assert source["source_sha256"]==rec["source_sha256"]
        assert source["source_url"]==rec["source_url"]
        assert "source_text" not in source
    assert chat("Calculate 0.1 plus 0.2")["proof_verified"]


@pytest.mark.parametrize("mutation", ["pin","source","scope","unapproved","expired","span","duplicate","conflict","other_mode","bad_relation","source_query","path"])
def test_fail_closed(service,monkeypatch,mutation):
    bind,chat,records,bundle,_,_=service
    if mutation=="source": records[0]["source_text"]+="changed"
    elif mutation=="scope": records[0]["scope"]="private"
    elif mutation=="unapproved": records[0]["approved"]=False
    elif mutation=="expired": records[0]["expires_at"]="2000-01-01T00:00:00Z"
    elif mutation=="span": records[0]["evidence_start"]=9999
    elif mutation=="duplicate": records.append(dict(records[0]))
    elif mutation=="conflict": records.append(make_record(4,"Atlas Building","located_in","Different City"))
    elif mutation=="bad_relation": records[0]["relation"]="invented_relation"
    elif mutation=="source_query": records[0]["source_url"]+="?secret=example"
    bind(records,mode="lab" if mutation=="other_mode" else "research")
    if mutation=="pin": bundle.write_bytes(bundle.read_bytes()+b" ")
    if mutation=="path": monkeypatch.setenv("QC_REVIEWED_RELATION_BUNDLE","../../untrusted.json")
    result=chat("Evidence path: Atlas Building | located_in")
    assert not result["proof_verified"]
    assert "proof" not in result


def test_no_cross_mode_or_force_local(service):
    bind,chat,_,_,db,_=service
    bind()
    for mode in ("lab", "cyber"):
        assert not chat("Evidence path: Atlas Building | located_in",mode)["proof_verified"]
    result=engine.process_message(db,"Evidence path: Atlas Building | located_in","guard-test","guard-test",mode="research",force_local=True)
    assert not result.get("proof_verified")


def test_semantic_interpretation_never_masquerades_as_proven(service):
    bind,_,_,_,db,_=service
    bind()
    facts,sources=load_reviewed_relationships(db,"research")
    question="Which region contains Atlas Building?"
    proposal={"question_sha256":sha256(question.encode()).hexdigest(),"subject":"Atlas Building","relations":["located_in","located_in"]}
    result=verify_semantic_proposal(question,json.dumps(proposal),facts,sources)
    assert result["status"]=="conditional_path_verified"
    assert result["answer_verified"] is False and result["semantic_interpretation_qualified"] is False
    assert result["conditional_proof"]["links"][-1]["object"]=="Ember Region"
    for bad in ({**proposal,"question_sha256":"0"*64},
                {**proposal,"relations":["located_in","made_up"]},
                {**proposal,"subject":"Fabricated Building"},
                {**proposal,"facts":[{"subject":"Fabricated"}]},
                {**proposal,"subject":"Atlas Building | located_in"}):
        assert verify_semantic_proposal(question,json.dumps(bad),facts,sources)=={"status":"held","answer_verified":False}


def test_admin_review_revoke_and_no_resurrection(service):
    bind,chat,records,_,db,client=service
    digest=bind(approve=False)
    body={"kind":"public_relation","mode":"research","record_id":"r1","bundle_sha256":digest}
    assert client.post("/approved/review",json=body).status_code in (401,403)
    assert client.post("/approved/review",headers={"X-QC-API-Key":"synthetic-user"},json=body).status_code in (401,403)
    admin={"X-QC-Admin-Key":"synthetic-admin"}
    assert client.post("/approved/review",headers=admin,json={**body,"subject":"made up"}).status_code==400
    assert client.post("/approved/review",headers=admin,json={**body,"bundle_sha256":"0"*64}).status_code==400
    ready=client.get("/approved/reviewable?mode=research",headers=admin).json
    assert len(ready["reviewable_relationships"])==3 and ready["approved_relationships"]==[]
    assert "source_text" not in ready["reviewable_relationships"][0]
    response=client.post("/approved/review",headers=admin,json=body)
    assert response.status_code==201
    ident=response.json["id"]
    proof=chat("Evidence path: Atlas Building | located_in")["proof"]
    assert proof["links"][0]["records"][0]["reviewed_source"]["review_id"]==ident
    assert client.post(f"/approved/{ident}/revoke",headers=admin).json["revoked"]
    assert not chat("Evidence path: Atlas Building | located_in")["proof_verified"]
    # A different source bundle may not inherit previous approvals.
    digest2=bind(approve=False)
    assert digest2==digest
    assert not chat("Evidence path: Atlas Building | located_in")["proof_verified"]
    renewed=client.post("/approved/review",headers=admin,json=body)
    assert renewed.status_code==201 and renewed.json["id"]!=ident
    assert chat("Evidence path: Atlas Building | located_in")["proof_verified"]
    records[0]=make_record(1,"Atlas Building","located_in","Other City")
    bind(approve=False)
    assert not chat("Evidence path: Atlas Building | located_in")["proof_verified"]


def test_separated_salutation_preserves_explicit_reviewed_proof_contract(service):
    bind, chat, _, _, path, _ = service
    question="Hello QC, please Evidence path: Atlas Building | located_in | located_in | part_of"
    pending=chat(question,session_id="salutation-pending",user_id="fixture-salutation")
    assert pending.get("proof_verified") is False
    bind()
    verified=chat(question,session_id="salutation-verified",user_id="fixture-salutation")
    assert verified.get("proof_verified") is True
    assert verified["proof"]["links"][-1]["object"]=="Fictional Union"
    assert all(link["records"][0]["reviewed_source"]["fact_sha256"] for link in verified["proof"]["links"])
    with database.get_db(path) as connection:
        row=connection.execute("SELECT content FROM turns WHERE session_id=? AND role='user'",("salutation-verified",)).fetchone()
    assert row["content"]==question
