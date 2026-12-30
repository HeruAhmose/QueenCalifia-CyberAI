"""Synthetic dual-dialect upgrade/rollback and actual authenticated recall route."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import os
import hashlib
import sqlite3
import threading
import uuid
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import pytest
from flask import Flask
from core import database
from backend.modules.conversation import engine, hardening
from backend.modules.conversation.memory_view import load_active_memories
from backend.modules.identity import store

USER = "fictional-chronology"
OTHER = "fictional-other"
NOW = "2026-01-01T00:00:00+00:00"
FUTURE = "2099-01-01T00:00:00+00:00"
EXPIRED = "2000-01-01T00:00:00+00:00"


def _safe_postgres_url():
    raw = os.getenv("QC_TEST_POSTGRES_URL", "").strip()
    url = urlsplit(raw)
    if url.hostname not in {"127.0.0.1", "localhost", "::1"} or url.path != "/queen_ci":
        pytest.skip("Only the disposable CI loopback queen_ci test database is allowed")
    return raw, url


@pytest.fixture(params=["sqlite", "postgresql"])
def legacy_db(request, monkeypatch, tmp_path):
    for key in ("QC_DATABASE_URL", "DATABASE_URL", "QC_DB_PATH"):
        monkeypatch.delenv(key, raising=False)
    path = tmp_path / "synthetic-chronology.sqlite"
    monkeypatch.setattr(database, "_resolve_sqlite_path", lambda _: path)
    schema = None
    root = None
    if request.param == "postgresql":
        import psycopg
        from psycopg import sql
        root, url = _safe_postgres_url()
        schema = "qc_memory_" + uuid.uuid4().hex
        with psycopg.connect(root) as conn:
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        params = dict(parse_qsl(url.query))
        params["options"] = "-csearch_path=" + schema
        scoped = urlunsplit((url.scheme, url.netloc, url.path, urlencode(params), url.fragment))
        monkeypatch.setenv("QC_DATABASE_URL", scoped)
    try:
        source = database.POSTGRES_SCHEMA if schema else database.SQLITE_SCHEMA
        # Recreate the pre-upgrade schema and pre-upgrade writer contract.
        with database.get_db(path) as conn:
            for statement in database._schema_statements(source):
                if "conversation_memory_assertions" not in statement:
                    conn.execute(statement)
        yield path, request.param
    finally:
        if schema:
            with psycopg.connect(root) as conn:
                conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def _old_insert(path, key, value, *, subject=USER, expiry=None, source="conversation"):
    # Same legacy writer SQL semantics; optional expiry is only a synthetic fixture.
    with database.get_db(path) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO memories (user_id,key,value,confidence,source,created_at,expires_at) "
            "VALUES (?,?,?,?,?,?,?)", (subject,key,value,0.82,source,NOW,expiry)
        )


def _rows(path, table):
    assert table in {"memories", "conversation_memory_assertions"}
    with database.get_db(path) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM " + table + " ORDER BY id").fetchall()]


def _values(path, subject=USER):
    return {row["key"]: row["value"] for row in load_active_memories(path, subject)}


def _journal_exists(path, dialect):
    with database.get_db(path) as conn:
        if dialect == "sqlite":
            return bool(conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='conversation_memory_assertions'").fetchone())
        return conn.execute("SELECT to_regclass('conversation_memory_assertions') AS name").fetchone()["name"] is not None


def test_upgrade_rolls_back_and_preserves_old_rows(legacy_db, monkeypatch):
    path, dialect = legacy_db
    _old_insert(path, "choice", "amber")
    _old_insert(path, "choice", "blue")
    _old_insert(path, "choice", "amber")
    before = _rows(path, "memories")
    assert [r["value"] for r in before] == ["amber", "blue"]
    assert not _journal_exists(path, dialect)
    original = database.DatabaseConnection.execute
    def fail_after_trigger(conn, sql, params=()):
        result = original(conn, sql, params)
        if sql.startswith("CREATE TRIGGER IF NOT EXISTS qc_conversation_memory_assertion") or sql.startswith("CREATE OR REPLACE TRIGGER qc_conversation_memory_assertion"):
            raise RuntimeError("fixture upgrade interruption")
        return result
    with monkeypatch.context() as scoped:
        scoped.setattr(database.DatabaseConnection, "execute", fail_after_trigger)
        with pytest.raises(RuntimeError, match="fixture upgrade interruption"):
            database.init_db(path)
    assert not _journal_exists(path, dialect)
    assert _rows(path, "memories") == before
    database.init_db(path)
    assert _rows(path, "memories") == before
    assert _rows(path, "conversation_memory_assertions") == []
    assert _values(path) == {"choice": "blue"}
    # Mixed-version writer cutover: legacy SQL still appends each assertion.
    _old_insert(path, "choice", "amber")
    assert _values(path) == {"choice": "amber"}
    assert _rows(path, "memories") == before
    database.init_db(path)  # repeat boot must not duplicate or erase events
    assert len(_rows(path, "conversation_memory_assertions")) == 1
    assert _values(path) == {"choice": "amber"}
    engine.save_memory(path, USER, "choice", "blue")
    _old_insert(path, "choice", "amber")
    assert _values(path) == {"choice": "amber"}
    assert [r["value"] for r in _rows(path, "conversation_memory_assertions")] == ["amber", "blue", "amber"]
    # The old reader still observes B from the deduplicated legacy cache.
    # No old-reader traffic may be reopened after the new chronology is in use.
    with database.get_db(path) as conn:
        old=conn.execute("SELECT value FROM memories WHERE user_id=? AND key=? ORDER BY id DESC LIMIT 1",
                         (USER,"choice")).fetchone()
    assert old["value"]=="blue" and _values(path)=={"choice":"amber"}


def test_assertion_rollback_identity_and_expiry(legacy_db, monkeypatch):
    path, _ = legacy_db
    database.init_db(path)
    monkeypatch.setattr(engine, "utc_now", lambda: NOW)
    engine.save_memory(path, USER, "choice", "amber", 0.91)
    engine.save_memory(path, USER, "choice", "blue", 0.92)
    engine.save_memory(path, USER, "choice", "amber", 0.93)
    assert _values(path) == {"choice": "amber"}
    seen = load_active_memories(path, USER)[0]
    assert seen["confidence"] == 0.93 and seen["created_at"] == NOW
    assert len(_rows(path, "memories")) == 2
    _old_insert(path, "choice", "foreign", subject=OTHER)
    assert _values(path, OTHER) == {"choice": "foreign"}
    before = [_rows(path, table) for table in ("memories", "conversation_memory_assertions")]
    with pytest.raises(RuntimeError, match="fixture writer interruption"):
        with database.get_db(path) as conn:
            conn.execute("INSERT OR IGNORE INTO memories(user_id,key,value,confidence,source,created_at) VALUES (?,?,?,?,'conversation',?)",
                         (USER,"choice","green",0.88,NOW))
            raise RuntimeError("fixture writer interruption")
    assert [_rows(path, table) for table in ("memories", "conversation_memory_assertions")] == before
    _old_insert(path,"choice","blue",expiry=EXPIRED)
    assert _values(path) == {}
    _old_insert(path,"choice","amber",expiry="invalid time")
    assert _values(path) == {}
    # A fresh assertion (not passive recall) has a new expiry policy.
    engine.save_memory(path, USER, "choice", "amber", 0.90)
    assert _values(path) == {"choice":"amber"}
    # Preserve existing identity promotion's unique-value dedup.
    count = len(_rows(path,"conversation_memory_assertions"))
    first=store.create_proposal(path,"personal","fixture","dedup-marker",score=0.91,source="fixture")
    store.promote_proposal_to_memory(path,first["id"])
    second=store.create_proposal(path,"personal","fixture","dedup-marker",score=0.92,source="fixture")
    store.promote_proposal_to_memory(path,second["id"])
    identity=[r for r in _rows(path,"memories") if r["user_id"]=="qc_identity"]
    assert len(identity)==1 and identity[0]["confidence"]==0.91
    assert len(_rows(path,"conversation_memory_assertions"))==count
    assert _values(path,"qc_identity")=={"fixture":"dedup-marker"}
    before = _rows(path,"conversation_memory_assertions")
    assert load_active_memories(path,USER)==load_active_memories(path,USER)
    assert _rows(path,"conversation_memory_assertions")==before


def test_authenticated_memory_and_chat_entrypoints(legacy_db, monkeypatch):
    path, _ = legacy_db
    database.init_db(path)
    # Route imports the installed dashboard package convention.
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]/"backend"))
    from modules.conversation import engine as route_engine
    from modules.conversation.routes import conversation_bp
    monkeypatch.setattr(route_engine, "resolve_inference_route", lambda *_: route_engine._symbolic_route("fixture", None, "fixture"))
    def blocked(*a, **k):
        raise AssertionError("unexpected inference dispatch")
    monkeypatch.setattr(route_engine, "_call_external_llm", blocked)
    for key in ("QC_API_KEYS_JSON","QC_API_KEYS_FILE","QC_API_KEY_PEPPER","QC_REVIEWED_RELATION_BUNDLE","QC_REVIEWED_RELATION_SHA256"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("QC_NO_AUTH","0")
    monkeypatch.setenv("QC_PRODUCTION","0")
    monkeypatch.setenv("QC_API_KEY","fixture-chronology-user")
    app=Flask(__name__)
    app.testing=True
    app.config["settings"]=SimpleNamespace(db_path=path,max_message_chars=8192)
    app.register_blueprint(conversation_bp,url_prefix="/api/chat")
    client=app.test_client()
    url="/api/chat/memories?user_id="+USER
    assert client.get(url).status_code==401
    header={"X-QC-API-Key":"fixture-chronology-user"}
    for value in ("Amber","Blue","Amber"):
        result=client.post("/api/chat/",headers=header,json={
            "user_id":USER,"session_id":"fixture-session","mode":"cyber",
            "message":"Remember this: my primary SIEM is "+value+".",
        })
        assert result.status_code==200,result.json
    result=client.get(url,headers=header)
    assert result.status_code==200
    assert [(r["key"],r["value"]) for r in result.json["memories"]]==[("siem","Amber")]
    assert set(result.json["memories"][0])=={"key","value","confidence","source","created_at"}
    recall=client.post("/api/chat/",headers=header,json={
        "user_id":USER,"session_id":"fixture-session","mode":"cyber","message":"Which SIEM platform do we use?",
    })
    assert recall.status_code==200 and "Amber" in recall.json["reply"] and "Blue" not in recall.json["reply"]
    assert [r["value"] for r in _rows(path,"conversation_memory_assertions")]==["Amber","Blue","Amber"]
    # Combined #288 subject-binding / PR287 chronology boundary. A rejected
    # session claimant must not append either a legacy value or journal event
    # and must not update the owner's session or transcript/audit history.
    tables=("sessions","turns","memories","conversation_memory_assertions","audit_log","telemetry_events")
    def snapshot():
        with database.get_db(path) as conn:
            return {table:[dict(row) for row in conn.execute("SELECT * FROM "+table+" ORDER BY id").fetchall()]
                    for table in tables}
    before=snapshot()
    denial=client.post("/api/chat/",headers=header,json={
        "user_id":OTHER,"session_id":"fixture-session","mode":"cyber",
        "message":"Remember this: my primary SIEM is Green.",
    })
    assert denial.status_code==409 and denial.json=={"error":"session is not available for this subject"}
    assert snapshot()==before
    other=client.get("/api/chat/memories?user_id="+OTHER,headers=header)
    assert other.json["memories"]==[]
    # Legacy storage-level writer from the quiesced old reader version still
    # journals the assertion; it is NOT a reason to permit old API traffic.
    _old_insert(path,"siem","Blue")
    assert client.get(url,headers=header).json["memories"][0]["value"]=="Blue"
    result=client.post("/api/chat/",headers=header,json={
        "user_id":USER,"session_id":"fixture-session","mode":"cyber",
        "message":"Remember this: my primary SIEM is Amber.",
    })
    assert result.status_code==200
    assert client.get(url,headers=header).json["memories"][0]["value"]=="Amber"
    assert [r["value"] for r in _rows(path,"conversation_memory_assertions")]==["Amber","Blue","Amber","Blue","Amber"]
    assert len([r for r in _rows(path,"memories") if r["user_id"]==USER])==2


def test_postgresql_commit_order(legacy_db, monkeypatch, tmp_path):
    path,dialect=legacy_db
    if dialect!="postgresql":
        pytest.skip("PostgreSQL specific concurrency and copy contract")
    database.init_db(path)
    entered=threading.Event()
    release=threading.Event()
    second_started=threading.Event()
    second_completed=threading.Event()
    def first():
        with database.get_db(path) as conn:
            conn.execute("INSERT OR IGNORE INTO memories(user_id,key,value,confidence,source,created_at) VALUES (?,?,?,?,'conversation',?)",
                         (USER,"order","first",0.8,NOW))
            entered.set()
            assert release.wait(10)
    def second():
        assert entered.wait(10)
        second_started.set()
        _old_insert(path,"order","second")
        second_completed.set()
    with ThreadPoolExecutor(max_workers=2) as pool:
        a,b=pool.submit(first),pool.submit(second)
        try:
            assert second_started.wait(10)
            assert not second_completed.wait(0.2)
        finally:
            release.set()
        a.result(timeout=10);b.result(timeout=10)
    assert [r["value"] for r in _rows(path,"conversation_memory_assertions")]==["first","second"]
    assert _values(path)=={"order":"second"}


@pytest.mark.parametrize("source_upgraded", [False, True])
def test_primary_copy_preserves_journal_and_rollback(legacy_db, monkeypatch, tmp_path, source_upgraded):
    path,dialect=legacy_db
    if dialect!="postgresql":
        pytest.skip("SQLite-to-PostgreSQL copy contract")
    from scripts import migrate_primary_sqlite_to_postgres as migration
    source=tmp_path/"copy-source.sqlite"
    with sqlite3.connect(source) as conn:
        for statement in database._schema_statements(database.SQLITE_SCHEMA):
            if statement.startswith("CREATE TABLE IF NOT EXISTS memories ") or (source_upgraded and "conversation_memory_assertions" in statement):
                conn.execute(statement)
        if source_upgraded:
            for statement in database.SQLITE_CONVERSATION_MEMORY_JOURNAL_DDL:
                conn.execute(statement)
        for value in ("A","B","A"):
            conn.execute("INSERT OR IGNORE INTO memories(user_id,key,value,confidence,source,created_at) VALUES (?,?,?,?,'conversation',?)",
                         (USER,"color",value,0.8,NOW))
    digest_before=hashlib.sha256(source.read_bytes()).hexdigest()
    # Pre-existing empty upgraded target has a trigger. Import must not replay legacy rows into its journal.
    database.init_db(path)
    # init_db seeds trusted sources; source only declares memories and its journal.
    original=migration._copy_table
    def interrupted(src,target,table):
        result=original(src,target,table)
        if table=="memories":
            raise RuntimeError("fixture import interruption")
        return result
    with monkeypatch.context() as scoped:
        scoped.setattr(migration,"_copy_table",interrupted)
        with pytest.raises(RuntimeError,match="fixture import interruption"):
            migration.migrate(source,database.database_url())
    assert _rows(path,"memories")==[] and _rows(path,"conversation_memory_assertions")==[]
    _old_insert(path,"probe","trigger restored")
    assert _values(path)=={"probe":"trigger restored"}
    with database.get_db(path) as conn:
        conn.execute("DELETE FROM conversation_memory_assertions")
        conn.execute("DELETE FROM memories")
    copied=migration.migrate(source,database.database_url())
    expected={"memories":2,"conversation_memory_assertions":3} if source_upgraded else {"memories":2}
    assert copied==expected
    assert _values(path)=={"color":"A" if source_upgraded else "B"}
    engine.save_memory(path,USER,"color","B" if source_upgraded else "A")
    assert _values(path)=={"color":"B" if source_upgraded else "A"}
    assert len(_rows(path,"conversation_memory_assertions"))==(4 if source_upgraded else 1)
    assert hashlib.sha256(source.read_bytes()).hexdigest()==digest_before
    # The consolidated runtime cutover uses a separate import implementation.
    # Exercise it independently against the same source bytes and empty fixture.
    from scripts.migrate_runtime_state_to_postgres import (
        SourceSpec, migrate_runtime_state, verify_postgres_manifest,
    )
    with database.get_db(path) as conn:
        conn.execute("DELETE FROM conversation_memory_assertions")
        conn.execute("DELETE FROM memories")
    manifest=migrate_runtime_state(sources=[SourceSpec("primary",source)],
                                   database_url=database.database_url())
    assert {name:entry["rows"] for name,entry in manifest["tables"].items()}==expected
    assert verify_postgres_manifest(database.database_url(),manifest)["verified"]
    assert _values(path)=={"color":"A" if source_upgraded else "B"}
    assert len(_rows(path,"conversation_memory_assertions"))==(3 if source_upgraded else 0)
    engine.save_memory(path,USER,"color","B" if source_upgraded else "A")
    assert _values(path)=={"color":"B" if source_upgraded else "A"}
    assert hashlib.sha256(source.read_bytes()).hexdigest()==digest_before
