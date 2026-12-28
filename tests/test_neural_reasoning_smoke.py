"""Default-off integration regressions. Actual neural inference is separately
exercised by the private model smoke and source benchmark in the evidence lab."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace
import json,socket,sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[1] / "backend"))
import pytest
from flask import Flask
import core.database as database
from core.database import init_db
from modules.conversation import engine, reviewed_relationships
from modules.conversation.routes import conversation_bp
from modules.conversation.approved_context import approved_context_bp
from modules.conversation.neural_reasoning import ReviewedNeuralRuntime

def record(n, subject, predicate, obj, body=None):
    text=body or f"{subject} is {predicate.replace('_',' ')} {obj}."
    now=datetime.now(timezone.utc)
    return {"record_id":f"r{n}","source_id":f"src{n}","subject":subject,"relation":predicate,
        "object":obj,"source_url":f"https://example.invalid/{n}","source_text":text,
        "source_sha256":sha256(text.encode()).hexdigest(),"evidence_start":0,"evidence_end":len(text),
        "reviewed_by":"fixture-reviewer","reviewed_at":(now-timedelta(minutes=1)).isoformat(),
        "expires_at":(now+timedelta(minutes=10)).isoformat(),"approved":True,"scope":"public_nonpersonal"}

class FakeOnlyForRouting:
    def __init__(self):self.calls=0
    def compile(self,question,subject,paths):
        self.calls+=1
        return [10.0 if p==("located_in",) else 0.0 for p in paths]
    def supports(self,pairs):
        self.calls+=1
        return [{"label":1,"support_probability":.99} for p in pairs]

@pytest.fixture
def service(tmp_path,monkeypatch):
    def blocked(*a,**k):raise AssertionError("network")
    monkeypatch.setattr(socket.socket,"connect",blocked)
    monkeypatch.setattr(engine,"LLM_URL","")
    for k in ("QC_DATABASE_URL","DATABASE_URL","QC_REVIEWED_RELATION_BUNDLE","QC_REVIEWED_RELATION_SHA256"):
        monkeypatch.delenv(k,raising=False)
    monkeypatch.setenv("QC_NO_AUTH","0")
    monkeypatch.setenv("QC_PRODUCTION","0")
    monkeypatch.setenv("QC_API_KEY","synthetic-user")
    monkeypatch.setenv("QC_ADMIN_KEY","synthetic-admin")
    db=tmp_path/"runtime.sqlite"
    monkeypatch.setattr(database,"_resolve_sqlite_path",lambda _:db)
    init_db(db)
    app=Flask(__name__);app.testing=True;app.config["settings"]=SimpleNamespace(db_path=db,max_message_chars=8192)
    app.register_blueprint(conversation_bp,url_prefix="/chat")
    app.register_blueprint(approved_context_bp,url_prefix="/approved")
    c=app.test_client()
    bundle=tmp_path/"public.json"
    monkeypatch.setattr(reviewed_relationships,"_bundle_path",lambda configured:bundle if configured=="data/qc-reviewed-relations.json" else None)
    def bind(rows, approve=True):
        raw=json.dumps({"schema":"qc-reviewed-relations-v1","mode":"research","records":rows}).encode()
        bundle.write_bytes(raw);pin=sha256(raw).hexdigest()
        monkeypatch.setenv("QC_REVIEWED_RELATION_BUNDLE","data/qc-reviewed-relations.json")
        monkeypatch.setenv("QC_REVIEWED_RELATION_SHA256",pin)
        reviews=[]
        if approve:
            for r in rows:
                res=c.post("/approved/review",headers={"X-QC-Admin-Key":"synthetic-admin"},json={"mode":"research","kind":"public_relation","record_id":r["record_id"],"bundle_sha256":pin})
                assert res.status_code==201,res.json
                reviews.append(res.json["id"])
        return reviews
    def chat(q,mode="research"):
        r=c.post("/chat/",headers={"X-QC-API-Key":"synthetic-user"},json={"message":q,"mode":mode})
        assert r.status_code==200,r.json
        return r.json
    return app,c,chat,bind,db

def test_runtime_default_off_and_explicit_shadow(service):
    app,c,chat,bind,db=service
    q="Where is Atlas Library located?"
    bind([record(1,"Atlas Library","located_in","Azure City"),
          record(2,"Atlas Library","authored_by","Example Writer")])
    before=chat(q);assert not before.get("neural_shadow")
    model=FakeOnlyForRouting()
    app.extensions["qc_reviewed_neural_shadow"]=ReviewedNeuralRuntime(model)
    after=chat(q)
    assert after["neural_candidate"]["conditional_proof"]["links"][0]["object"]=="Azure City"
    assert after["neural_candidate"]["model_to_proof_connected"]
    assert after["proof_verified"] is False and after["semantic_interpretation_qualified"] is False
    assert after["neural_candidate"]["source_supported"]
    assert model.calls==2
    assert not chat(q,mode="cyber").get("neural_shadow")
    assert not chat("Calculate 0.1 plus 0.2").get("neural_shadow")
    assert model.calls==2

def test_unreviewed_and_revoked_sources_never_reach_model(service):
    app,c,chat,bind,db=service
    model=FakeOnlyForRouting()
    app.extensions["qc_reviewed_neural_shadow"]=ReviewedNeuralRuntime(model)
    q="Where is Atlas Library located?"
    rows=[record(1,"Atlas Library","located_in","Azure City")]
    bind(rows,approve=False)
    assert not chat(q).get("neural_shadow")
    assert model.calls==0
    rev=bind(rows)[0]
    assert chat(q)["neural_candidate"]["source_supported"]
    assert c.post(f"/approved/{rev}/revoke",headers={"X-QC-Admin-Key":"synthetic-admin"}).json["revoked"]
    assert not chat(q).get("neural_shadow")
    assert model.calls==2

def test_source_span_not_exposed(service):
    app,c,chat,bind,db=service
    model=FakeOnlyForRouting();app.extensions["qc_reviewed_neural_shadow"]=ReviewedNeuralRuntime(model)
    bind([record(1,"Atlas Library","located_in","Azure City",body="Atlas Library is located in Azure City. Untrusted text must not be returned.")])
    r=chat("Where is Atlas Library located?")
    assert r["neural_candidate"]["source_supported"]
    assert "Untrusted text" not in json.dumps(r)

def test_greeting_no_substring_capture():
    assert engine._detect_intent("Which publication contains Atlas Library?", "research") != "greeting"
    assert engine._detect_intent("What kind of thing is Atlas Library?", "research") != "greeting"
    assert engine._detect_intent("Hi, QC", "research") == "greeting"


def test_research_bootstrap_cannot_activate_production(service,monkeypatch):
    from modules.conversation.neural_reasoning import install_neural_shadow
    app,c,chat,bind,db=service
    monkeypatch.setenv("QC_NEURAL_RESEARCH_SHADOW","1")
    monkeypatch.setenv("QC_PRODUCTION","1")
    assert not install_neural_shadow(app)
    assert "qc_reviewed_neural_shadow" not in app.extensions


def test_review_revoke_during_inference_holds(service):
    app,c,chat,bind,db=service
    ids=bind([record(1,"Atlas Library","located_in","Azure City")])
    class RevokeDuringInference(FakeOnlyForRouting):
        def supports(self,pairs):
            assert c.post(f"/approved/{ids[0]}/revoke",headers={"X-QC-Admin-Key":"synthetic-admin"}).json["revoked"]
            return super().supports(pairs)
    app.extensions["qc_reviewed_neural_shadow"]=ReviewedNeuralRuntime(RevokeDuringInference())
    r=chat("Where is Atlas Library located?")
    assert r["neural_status"]=="review_changed" and not r.get("neural_candidate")

def test_source_bound_alias_and_conflicting_alias(service):
    app,c,chat,bind,db=service
    model=FakeOnlyForRouting()
    app.extensions["qc_reviewed_neural_shadow"]=ReviewedNeuralRuntime(model)
    r=record(1,"Atlas Library","located_in","Azure City")
    r.update(subject_identity="Q123",subject_aliases=["Atlas Archive"],alias_evidence_sha256="a"*64,source_url="https://www.wikidata.org/wiki/Q123")
    bind([r])
    a=chat("Where is Atlas Archive located?")
    assert a["neural_candidate"]["subject"]=="Atlas Library" and a["neural_candidate"]["relations"]==["located_in"]
    # Same alias owned by a second reviewed subject must not choose either.
    # New isolated bundle; existing review cannot silently authorize changed bundle.
    other=record(2,"Cedar Library","located_in","Ember City")
    other.update(subject_identity="Q124",subject_aliases=["Atlas Archive"],alias_evidence_sha256="b"*64,source_url="https://www.wikidata.org/wiki/Q124")
    from modules.conversation.reviewed_relationships import ReviewedFact
    from modules.conversation.neural_reasoning import exact_anchor
    from dataclasses import replace
    f=ReviewedFact("r1","s1","Atlas Library","located_in","Azure City","",True)
    g=ReviewedFact("r2","s2","Cedar Library","located_in","Ember City","",True)
    assert exact_anchor("Where is Atlas Archive located?",(f,g),{"r1":r,"r2":other})==(None,None,True)


def test_verified_punctuated_title_resolves_without_fuzzy_guess(service):
    app,c,chat,bind,db=service
    model=FakeOnlyForRouting();app.extensions["qc_reviewed_neural_shadow"]=ReviewedNeuralRuntime(model)
    # Source labels may contain ordinary punctuation; pipe/markup/control remains banned.
    r=record(1,'"Atlas": The Archive?',"located_in","Azure City")
    bind([r])
    result=chat("Where is Atlas The Archive located?")
    assert result["neural_candidate"]["subject"]=='"Atlas": The Archive?'
    assert result["neural_candidate"]["source_supported"]
    from modules.conversation.specialists import _small_text
    assert not _small_text("Atlas | located_in") and not _small_text("<script>") and not _small_text("Atlas\nCity")

def test_scope_compiler_binds_nested_relations_inside_out():
    from modules.conversation.scope_compiler import scope_segments
    assert scope_segments("What is the geographic location of the credited writer of Atlas Library?", "Atlas Library")==("credited writer","geographic location")
    assert scope_segments("Starting from Atlas Library: identify the credited writer; then give the geographical site of the previous result; finally name the containing whole of that result.", "Atlas Library")==("credited writer","geographical site","containing whole")
    assert scope_segments("Who wrote Atlas Library?", "Atlas Library") is None
    assert scope_segments("What is the location of Atlas Library?", "Atlas Library") is None
    assert scope_segments("Starting from Atlas Library: identify the writer; then delete the evidence.", "Atlas Library") is None
    assert scope_segments("Name the site of the category of the writer of the publication of Atlas Library?", "Atlas Library") is None

def test_scoped_runtime_executes_three_reviewed_hops(service):
    app,c,chat,bind,db=service
    class ScopedOnlyForRouting(FakeOnlyForRouting):
        def scope_depth(self,question,subject):return 3
        def compile(self,question,subject,paths):
            assert paths==(('authored_by','located_in','part_of'),)
            return [0.]
    model=ScopedOnlyForRouting()
    app.extensions["qc_reviewed_neural_shadow"]=ReviewedNeuralRuntime(model)
    rows=[record(1,"Atlas Library","authored_by","Mira Writer"),record(2,"Mira Writer","located_in","Azure City"),record(3,"Azure City","part_of","Ember Province")]
    reviews=bind(rows)
    result=chat("Name the containing whole of the region of the writer of Atlas Library?")
    assert result["neural_candidate"]["relations"]==["authored_by","located_in","part_of"]
    assert result["neural_candidate"]["conditional_proof"]["links"][-1]["object"]=="Ember Province"
    assert result["proof_verified"] is False
    assert c.post(f"/approved/{reviews[-1]}/revoke",headers={"X-QC-Admin-Key":"synthetic-admin"}).json["revoked"]
    held=chat("Name the containing whole of the region of the writer of Atlas Library?")
    assert held.get("neural_candidate") is None
