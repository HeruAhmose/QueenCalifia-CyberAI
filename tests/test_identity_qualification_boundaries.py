"""Synthetic identity and qualification boundary regression, no external services."""
import os, sqlite3, socket
from types import SimpleNamespace
import pytest
from core.database import init_db, get_db
from backend.modules.identity import engine as identity, store
from backend.modules.training import readiness_engine as readiness

@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("Network blocked in synthetic tests")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.delenv("QC_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)

@pytest.fixture
def local_db(tmp_path):
    return tmp_path/"fixture.db"

def proposal(db, lane="personal", score=.5):
    return identity.create_proposal(db,lane,"fixture","synthetic marker",score=score)["id"]

def test_approved_record_cannot_be_relabelled_rejected(local_db):
    init_db(local_db)
    pid=proposal(local_db)
    identity.approve_proposal(local_db,pid)
    with pytest.raises(ValueError):identity.reject_proposal(local_db,pid)
    assert store.get_proposal(local_db,pid)["status"]=="approved"
    with get_db(local_db) as db:
        assert db.execute("SELECT COUNT(*) AS n FROM memories").fetchone()["n"]==1

def test_distinct_lane_records_preserve_lineage_without_fabricating_memory(local_db):
    init_db(local_db)
    p1=proposal(local_db,"personal");p2=proposal(local_db,"persona")
    identity.approve_proposal(local_db,p1);identity.approve_proposal(local_db,p2)
    state=identity.get_persona_state(local_db)["memory_lane_items"]
    values=state["personal"]+state["persona"]
    assert {x["proposal_id"] for x in values}=={p1,p2}
    assert sum(x["durable_memory"] for x in values)==1
    assert any(x["memory_id"] is None and not x["durable_memory"] for x in values)

@pytest.mark.parametrize("score",[-1,1.01,float("nan"),float("inf"),True,".5"])
def test_invalid_confidence_refused(local_db,score):
    init_db(local_db)
    with pytest.raises(ValueError):proposal(local_db,score=score)

def test_global_learning_uses_aggregate_not_personal_text(local_db):
    init_db(local_db)
    with get_db(local_db) as db:
        for subject in ["alpha-fixture","beta-fixture"]:
            db.execute("INSERT INTO sessions (id,user_id,mode,created_at,updated_at) VALUES (?,?,?,?,?)",(subject,subject,"research","2001-01-01T00:00:00Z","2001-01-01T00:00:00Z"))
            for i in range(3):
                db.execute("INSERT INTO turns(session_id,role,content,created_at) VALUES (?,?,?,?)",(subject,"user",subject+" private marker",f"2001-01-01T00:00:0{i}Z"))
    first=identity.run_learning_cycle(local_db);second=identity.run_learning_cycle(local_db)
    assert first["generated"]["proposals"]==1
    assert second["generated"]["proposals"]==0
    texts=[x["content"] for x in identity.list_pending(local_db)+identity.list_pending_reflections(local_db)]
    assert all("alpha-fixture" not in x and "beta-fixture" not in x and "private marker" not in x for x in texts)
    with get_db(local_db) as db:
        assert db.execute("SELECT COUNT(*) AS n FROM memories").fetchone()["n"]==0

def fake_app(paths, receipt=None):
    return SimpleNamespace(config={"qc_mount_debug":{"errors":[]}, "qc_database_boot_receipt":receipt},url_map=SimpleNamespace(iter_rules=lambda:[SimpleNamespace(rule=x) for x in paths]))
ROUTES=["/api/chat/","/api/vulns/scan","/api/market/sources","/api/identity/state","/healthz","/readyz","/api/forecast/run","/api/v1/telemetry/summary","/api/v1/predictor/status","/api/v1/evolution/status","/api/v1/quantum/readiness","/api/mesh/status","/api/incidents","/api/iocs"]
def test_route_metadata_and_valid_sqlite_only_preflight(tmp_path,monkeypatch):
    monkeypatch.setenv("QC_REDIS_URL","offline-fixture")
    receipt=init_db(tmp_path/"boot.db")
    good=readiness.run_readiness_checks(fake_app(ROUTES, receipt))
    assert good["preflight_checks_passed"] and not good["ready_for_advanced_training"]
    bad=readiness.run_readiness_checks(fake_app(["/api/chat-impostor"]+ROUTES[1:],receipt))
    assert not bad["preflight_checks_passed"] and not bad["ready_for_advanced_training"]
    missing=readiness.run_readiness_checks(fake_app(ROUTES[:6],receipt))
    assert not missing["preflight_checks_passed"]
    for invalid in (None, "arbitrary/path", {"required_schema_present":True}, receipt._replace(required_schema_present=False), receipt._replace(monotonic_at=float("nan")), receipt._replace(monotonic_at=receipt.monotonic_at+100000), receipt._replace(monotonic_at=receipt.monotonic_at-301)):
        result=readiness.run_readiness_checks(fake_app(ROUTES,invalid))
        assert not result["preflight_checks_passed"] and not result["ready_for_advanced_training"]
    monkeypatch.setenv("QC_DATABASE_URL","postgresql://offline-fixture/never-connected")
    assert not readiness.run_readiness_checks(fake_app(ROUTES,receipt))["preflight_checks_passed"]

def test_invalid_boot_database_cannot_issue_receipt(tmp_path,monkeypatch):
    from core import database
    badfile=tmp_path/"bad.db";badfile.write_text("not sqlite")
    monkeypatch.setattr(database,"_resolve_sqlite_path",lambda path:badfile)
    with pytest.raises(sqlite3.DatabaseError):init_db("data/qc_os.db")
    assert badfile.read_text()=="not sqlite"
    assert not readiness.run_readiness_checks(fake_app(ROUTES))["preflight_checks_passed"]

def test_request_cannot_cause_filesystem_or_database_lookup(tmp_path,monkeypatch):
    from flask import Flask
    from pathlib import Path
    from core import database
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]/"backend"))
    from modules.training.routes import training_bp
    monkeypatch.setenv("QC_NO_AUTH","1")
    monkeypatch.setenv("QC_PRODUCTION","0")
    app=Flask(__name__);app.testing=True;app.register_blueprint(training_bp,url_prefix="/api/training")
    app.config["qc_database_boot_receipt"]=init_db(tmp_path/"boot.db")
    def forbidden(*a,**k):raise AssertionError("no request-time DB or file lookup")
    client=app.test_client()
    with monkeypatch.context() as guard:
        guard.setattr(database,"get_db",forbidden)
        guard.setattr(database,"_resolve_sqlite_path",forbidden)
        guard.setattr(sqlite3,"connect",forbidden)
        guard.setattr(Path,"open",forbidden)
        plain=client.get("/api/training/readiness")
        forged=client.get("/api/training/readiness",query_string={"db_path":"../../synthetic-private.db","path":"/synthetic-private.db"})
        assert plain.status_code==forged.status_code==200
        assert plain.get_json()==forged.get_json()
        assert any(c["id"]=="conversation_database" and c["ok"] for c in plain.get_json()["checks"])


def seed_cycle(db):
    with get_db(db) as c:
        c.execute("INSERT INTO sessions(id,user_id,mode,created_at,updated_at) VALUES (?,?,?,?,?)",
                  ("synthetic-cycle","fixture","research","2001-01-01T00:00:00Z","2001-01-01T00:00:00Z"))
        for i in range(10):
            c.execute("INSERT INTO turns(session_id,role,content,created_at) VALUES (?,?,?,?)",
                      ("synthetic-cycle","user","private synthetic text",f"2001-01-01T00:00:{i:02d}Z"))

def state_counts(db):
    with get_db(db) as c:
        result={table:c.execute("SELECT COUNT(*) AS n FROM "+table).fetchone()["n"] for table in (
            "identity_proposals","identity_reflections","identity_persona_rules","identity_self_notes","memories","audit_log","telemetry_events")}
        exists=c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='identity_cycle_gate'").fetchone()
        result["gate"]=c.execute("SELECT COUNT(*) AS n FROM identity_cycle_gate").fetchone()["n"] if exists else 0
        return result

@pytest.mark.parametrize("stage",[
    "identity_proposals","identity_reflections","identity_persona_rules","identity_self_notes",
    "proposal_audit","cycle_audit","telemetry_events","identity_cycle_gate","final_audit",
])
def test_atomic_recovery_rolls_back_every_critical_stage(local_db,monkeypatch,stage):
    from core.database import DatabaseConnection
    init_db(local_db);seed_cycle(local_db)
    retained=proposal(local_db);identity.approve_proposal(local_db,retained)
    baseline=state_counts(local_db)
    orig=DatabaseConnection.execute
    def injected(c,sql,params=()):
        result=orig(c,sql,params)
        normalized=" ".join(sql.lower().split())
        matches=False
        if stage=="proposal_audit":
            matches="insert into audit_log" in normalized and params and params[0]=="identity_proposal_create"
        elif stage=="cycle_audit":
            matches="insert into audit_log" in normalized and params and params[0]=="learning_cycle"
        elif stage=="final_audit":
            matches="insert into audit_log" in normalized and params and params[0]=="learning_cycle_auto"
        else:
            matches=("insert into "+stage in normalized or "insert or replace into "+stage in normalized)
        if matches:raise RuntimeError("synthetic interruption after write")
        return result
    with monkeypatch.context() as patch:
        patch.setattr(DatabaseConnection,"execute",injected)
        with pytest.raises(RuntimeError,match="synthetic interruption"):
            identity.run_learning_cycle_if_due(local_db)
    assert state_counts(local_db)==baseline
    assert store.get_proposal(local_db,retained)["status"]=="approved"
    result=identity.run_learning_cycle_if_due(local_db)
    assert result["ok"] and not result.get("skipped",False)
    assert result["generated"]=={"proposals":1,"reflections":1,"rules":1,"self_notes":1}
    assert identity.run_learning_cycle_if_due(local_db)["reason"]=="interval_not_elapsed"
    after=state_counts(local_db)
    assert after["memories"]==baseline["memories"] and after["gate"]==1
    assert after["identity_proposals"]==baseline["identity_proposals"]+1

def test_abrupt_process_exit_then_fresh_process_recovery(tmp_path):
    import subprocess, sys, json
    from pathlib import Path
    root=Path(__file__).resolve().parents[1]
    isolated_env={"PATH":os.environ.get("PATH",""),"PYTHONPATH":str(root),"PYTHONDONTWRITEBYTECODE":"1"}
    guard="import socket\ndef denied(*a,**k): raise AssertionError('network blocked')\nsocket.socket.connect=denied\nsocket.create_connection=denied\n"
    child=guard+"""import os
from core.database import init_db,get_db,DatabaseConnection
from backend.modules.identity.engine import run_learning_cycle_if_due
p='data/qc_os.db';init_db(p)
with get_db(p) as c:
 c.execute('INSERT INTO sessions(id,user_id,mode,created_at,updated_at) VALUES (?,?,?,?,?)',('synthetic','fixture','research','2001','2001'))
 for i in range(10):c.execute('INSERT INTO turns(session_id,role,content,created_at) VALUES (?,?,?,?)',('synthetic','user','synthetic fixture','2001'))
orig=DatabaseConnection.execute
def injected(c,sql,params=()):
 r=orig(c,sql,params)
 if 'INSERT INTO identity_self_notes' in sql:os._exit(23)
 return r
DatabaseConnection.execute=injected
run_learning_cycle_if_due(p)
"""
    exited=subprocess.run([sys.executable,"-B","-c",child],cwd=tmp_path,env=isolated_env,capture_output=True,timeout=15)
    assert exited.returncode==23
    with sqlite3.connect(tmp_path/"data/qc_os.db") as c:
        for table in ("identity_proposals","identity_reflections","identity_persona_rules","identity_self_notes","memories","audit_log","telemetry_events"):
            assert c.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]==0
        gate=c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='identity_cycle_gate'").fetchone()
        assert not gate or c.execute("SELECT COUNT(*) FROM identity_cycle_gate").fetchone()[0]==0
    retry=guard+"""import json
from backend.modules.identity.engine import run_learning_cycle_if_due
a=run_learning_cycle_if_due('data/qc_os.db')
b=run_learning_cycle_if_due('data/qc_os.db')
print(json.dumps([a,b]))
"""
    restarted=subprocess.run([sys.executable,"-B","-c",retry],cwd=tmp_path,env=isolated_env,capture_output=True,timeout=15,check=True)
    a,b=json.loads(restarted.stdout)
    assert a["generated"]=={"proposals":1,"reflections":1,"rules":1,"self_notes":1}
    assert b["reason"]=="interval_not_elapsed"
    with sqlite3.connect(tmp_path/"data/qc_os.db") as c:
        assert c.execute("SELECT COUNT(*) FROM memories").fetchone()[0]==0
        assert c.execute("SELECT COUNT(*) FROM identity_self_notes").fetchone()[0]==1
        assert c.execute("SELECT COUNT(*) FROM audit_log WHERE event_type='learning_cycle_auto'").fetchone()[0]==1

def test_concurrent_successful_cycles_serialize(local_db):
    from concurrent.futures import ThreadPoolExecutor
    init_db(local_db);seed_cycle(local_db)
    with ThreadPoolExecutor(max_workers=6) as pool:
        results=list(pool.map(lambda _:identity.run_learning_cycle_if_due(local_db),range(6)))
    assert sum(not r.get("skipped",False) for r in results)==1
    assert sum(r.get("reason")=="interval_not_elapsed" for r in results)==5
    assert state_counts(local_db)["identity_self_notes"]==1
    assert state_counts(local_db)["memories"]==0
