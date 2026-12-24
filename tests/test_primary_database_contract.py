from __future__ import annotations

import concurrent.futures
import os
import threading
import uuid
from pathlib import Path

import pytest

from core import database


def _clear_database_env(monkeypatch):
    monkeypatch.delenv("QC_DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("QC_DB_PATH", raising=False)


def test_sqlite_primary_contract_remains_default(monkeypatch, tmp_path: Path):
    _clear_database_env(monkeypatch)
    db_path = tmp_path / "primary.db"

    assert database.database_backend() == "sqlite"
    database.init_db(db_path)
    database.log_event(db_path, "test", "sqlite", "primary-contract", {"ok": True})

    with database.get_db(db_path) as connection:
        row = connection.execute(
            "SELECT category, kind, subject FROM telemetry_events ORDER BY id DESC LIMIT 1"
        ).fetchone()

    assert dict(row) == {
        "category": "test",
        "kind": "sqlite",
        "subject": "primary-contract",
    }


def test_sqlite_primary_contract_rejects_untrusted_filesystem_path(monkeypatch):
    _clear_database_env(monkeypatch)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    forbidden = Path("/etc") / f"queen-califia-{uuid.uuid4().hex}.db"

    with pytest.raises(ValueError, match="not approved"):
        database.get_db(forbidden)

    assert not forbidden.exists()


def test_postgres_sql_translation_preserves_existing_call_surface():
    translated = database._postgres_sql(
        "INSERT OR IGNORE INTO memories (user_id,key,value) VALUES (?,?,?)"
    )
    assert translated == (
        "INSERT INTO memories (user_id,key,value) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING"
    )

    cycle = database._postgres_sql(
        "INSERT OR REPLACE INTO identity_cycle_gate (id, last_auto_at) VALUES (1, ?)"
    )
    assert cycle == (
        "INSERT INTO identity_cycle_gate (id, last_auto_at) VALUES (1, %s) "
        "ON CONFLICT (id) DO UPDATE SET last_auto_at = EXCLUDED.last_auto_at"
    )
    assert database._postgres_sql("BEGIN IMMEDIATE") == "SELECT pg_advisory_xact_lock(72427201)"


def _postgres_url() -> str:
    return os.getenv("QC_TEST_POSTGRES_URL", "").strip()


@pytest.mark.skipif(not _postgres_url(), reason="QC_TEST_POSTGRES_URL not configured")
def test_postgresql_migration_identity_and_concurrent_writes(monkeypatch, tmp_path: Path):
    url = _postgres_url()

    _clear_database_env(monkeypatch)
    source_path = tmp_path / "migration-source.db"
    database.init_db(source_path)
    database.log_event(source_path, "migration-test", "source", f"migrated-{uuid.uuid4()}", {"ok": True})

    from core import autonomy_loop

    assert autonomy_loop._acquire_lease(source_path, "migration-owner", ttl_seconds=300) is True

    actual_source = database._resolve_sqlite_path(source_path)
    assert actual_source.is_file()

    from scripts.migrate_primary_sqlite_to_postgres import migrate

    copied = migrate(actual_source, url)
    assert copied["trusted_sources"] == 6
    assert copied["telemetry_events"] == 1
    assert copied["qc_autonomy_lease"] == 1

    with database.get_db(source_path) as source:
        source_count = source.execute("SELECT COUNT(*) AS n FROM telemetry_events").fetchone()["n"]
        lease_count = source.execute(
            "SELECT COUNT(*) AS n FROM qc_autonomy_lease WHERE lease_name='autonomy_loop'"
        ).fetchone()["n"]
    assert source_count == 1
    assert lease_count == 1

    monkeypatch.setenv("QC_DATABASE_URL", url)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert database.database_backend() == "postgresql"
    database.init_db(tmp_path / "ignored.db")

    with database.get_db(tmp_path / "ignored.db") as connection:
        migrated_count = connection.execute("SELECT COUNT(*) AS n FROM telemetry_events").fetchone()["n"]
    assert migrated_count == 1

    from backend.modules.identity import store

    marker = f"pg-contract-{uuid.uuid4()}"
    proposal = store.create_proposal(
        tmp_path / "ignored.db",
        "cyber",
        "contract_test",
        marker,
        score=0.91,
        source="pytest",
    )
    assert isinstance(proposal["id"], int)
    assert proposal["content"] == marker

    promoted = store.promote_proposal_to_memory(tmp_path / "ignored.db", proposal["id"])
    assert promoted["status"] == "approved"

    with database.get_db(tmp_path / "ignored.db") as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS identity_cycle_gate (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                last_auto_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "INSERT OR REPLACE INTO identity_cycle_gate (id, last_auto_at) VALUES (1, ?)",
            (database.utc_now(),),
        )

    event_subject = f"concurrent-{uuid.uuid4()}"

    def write_event(index: int) -> None:
        database.log_event(
            tmp_path / "ignored.db",
            "postgres-contract",
            f"writer-{index}",
            event_subject,
            {"index": index},
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(write_event, range(12)))

    with database.get_db(tmp_path / "ignored.db") as connection:
        count = connection.execute(
            "SELECT COUNT(*) AS n FROM telemetry_events WHERE subject=?",
            (event_subject,),
        ).fetchone()["n"]
        memory = connection.execute(
            "SELECT value FROM memories WHERE user_id='qc_identity' AND value=?",
            (marker,),
        ).fetchone()
        connection.execute("DELETE FROM qc_autonomy_lease WHERE lease_name='autonomy_loop'")

    assert count == 12
    assert memory["value"] == marker

    barrier = threading.Barrier(2)

    def acquire(owner: str) -> bool:
        barrier.wait()
        return autonomy_loop._acquire_lease(tmp_path / "ignored.db", owner, ttl_seconds=300)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(acquire, ("postgres-owner-a", "postgres-owner-b")))

    assert sorted(results) == [False, True]

@pytest.mark.skipif(not _postgres_url(), reason="isolated CI PostgreSQL fixture not configured")
def test_postgres_identity_cycle_atomic_retry_in_disposable_schema(monkeypatch, tmp_path):
    """Exercise the existing CI loopback fixture, never an external/production DB."""
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
    import psycopg
    from psycopg import sql
    from backend.modules.identity import engine as identity
    from core.database import DatabaseConnection

    raw = _postgres_url()
    u = urlsplit(raw)
    if u.hostname not in {"127.0.0.1", "localhost", "::1"} or u.path != "/queen_ci":
        pytest.skip("Only the established disposable loopback queen_ci database is permitted")
    schema = "qc_identity_txn_" + uuid.uuid4().hex
    with psycopg.connect(raw) as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    params = dict(parse_qsl(u.query))
    params["options"] = "-csearch_path=" + schema
    scoped = urlunsplit((u.scheme,u.netloc,u.path,urlencode(params),u.fragment))
    monkeypatch.setenv("QC_DATABASE_URL", scoped)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("QC_AUTO_LEARNING_ENABLED", "1")
    monkeypatch.setenv("QC_AUTO_LEARNING_INTERVAL_MINUTES", "180")
    p = tmp_path / "ignored.db"
    with database.get_db(p) as c:
        assert c.execute("SELECT current_schema() AS name").fetchone()["name"] == schema
    database.init_db(p)
    with database.get_db(p) as c:
        c.execute("INSERT INTO sessions(id,user_id,mode,created_at,updated_at) VALUES (?,?,?,?,?)",
                  ("synthetic-pg","subject","research","2001","2001"))
        for i in range(10):
            c.execute("INSERT INTO turns(session_id,role,content,created_at) VALUES (?,?,?,?)",
                      ("synthetic-pg","user","synthetic private marker","2001"))
    marker=identity.create_proposal(p,"personal","fixture","approved sentinel")["id"]
    identity.approve_proposal(p,marker)
    tables=("identity_proposals","identity_reflections","identity_persona_rules","identity_self_notes","memories","audit_log","telemetry_events")
    def counts():
        with database.get_db(p) as c:
            assert c.execute("SELECT current_schema() AS name").fetchone()["name"] == schema
            return {table:c.execute("SELECT COUNT(*) AS n FROM "+table).fetchone()["n"] for table in tables}
    before=counts()
    orig=DatabaseConnection.execute
    def interrupted(c,statement,params=()):
        result=orig(c,statement,params)
        if "INSERT INTO identity_self_notes" in statement:
            raise RuntimeError("synthetic interruption after note")
        return result
    with monkeypatch.context() as ctx:
        ctx.setattr(DatabaseConnection,"execute",interrupted)
        with pytest.raises(RuntimeError,match="synthetic interruption"):
            identity.run_learning_cycle_if_due(p)
    assert counts()==before
    with database.get_db(p) as c:
        gate=c.execute("SELECT to_regclass('identity_cycle_gate') AS rel").fetchone()["rel"]
        assert gate is None or c.execute("SELECT COUNT(*) AS n FROM identity_cycle_gate").fetchone()["n"]==0
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        results=list(pool.map(lambda _:identity.run_learning_cycle_if_due(p),range(6)))
    assert sum(not x.get("skipped",False) for x in results)==1
    assert sum(x.get("reason")=="interval_not_elapsed" for x in results)==5
    after=counts()
    assert after["identity_self_notes"]==before["identity_self_notes"]+1
    assert after["identity_proposals"]==before["identity_proposals"]+1
    assert after["memories"]==before["memories"]
    assert identity.run_learning_cycle_if_due(p)["reason"]=="interval_not_elapsed"
    # The CI service container is destroyed by the workflow. Do not drop or
    # mutate any other schema or database.


@pytest.mark.parametrize("use_postgres", [False, True])
def test_market_history_cutoff_and_concurrent_observation_dedup(monkeypatch, tmp_path: Path, use_postgres: bool):
    """No live providers: verify one immutable fixture observation per exact retrieval."""
    url = _postgres_url() if use_postgres else ""
    if use_postgres and not url:
        pytest.skip("QC_TEST_POSTGRES_URL not configured")
    _clear_database_env(monkeypatch)
    if use_postgres:
        monkeypatch.setenv("QC_DATABASE_URL", url)
    db_path = tmp_path / "quant-fixture.db"
    database.init_db(db_path)
    symbol = "fixture-" + uuid.uuid4().hex
    def insert(_):
        database.save_market_snapshot(db_path, "synthetic", symbol, "fixture", 5, "FIX",
                                      {"observation": "single"}, recorded_at="2000-05-02T00:00:00+00:00")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(insert, range(12)))
    history = database.get_market_history(db_path, "synthetic", symbol)
    assert len(history) == 1
    database.save_market_snapshot(db_path, "synthetic", symbol, "fixture", 1, "FIX",
                                  {"observation": "earlier"}, recorded_at="2000-05-01T00:00:00+00:00")
    database.save_market_snapshot(db_path, "synthetic", symbol, "fixture", 99, "FIX",
                                  {"observation": "later"}, recorded_at="2000-05-03T00:00:00+00:00")
    assert [h["price"] for h in database.get_market_history(db_path, "synthetic", symbol)] == [1, 5, 99]
    assert [h["price"] for h in database.get_market_history(db_path, "synthetic", symbol, as_of="2000-05-02T00:00:00Z")] == [1, 5]


@pytest.mark.parametrize("use_postgres", [False, True])
def test_ecb_reference_history_rejects_legacy_units_and_duplicate_refresh(monkeypatch, tmp_path: Path, use_postgres: bool):
    url = _postgres_url() if use_postgres else ""
    if use_postgres and not url:
        pytest.skip("QC_TEST_POSTGRES_URL not configured")
    _clear_database_env(monkeypatch)
    if use_postgres:
        monkeypatch.setenv("QC_DATABASE_URL", url)
    db_path = tmp_path / "ecb-research-fixture.db"
    database.init_db(db_path)
    # Fictional test symbol, never queried from any provider.
    symbol = "EUR/ZZZ"
    observation_id = database.sha256(uuid.uuid4().hex)
    payload = {"symbol": symbol, "base_ccy": "EUR", "quote_ccy": "ZZZ",
               "quote_convention": database.MARKET_FX_QUOTE_CONVENTION,
               "source_observation_id": observation_id}
    database.save_market_snapshot(db_path, "forex", symbol, "ecb", 999, "ZZZ", {},
                                  recorded_at="2000-05-01T00:00:00Z")
    database.save_market_snapshot(db_path, "forex", symbol, "ecb", 1.5, "ZZZ", payload,
                                  recorded_at="2000-05-02T00:00:00Z")
    def refresh(i):
        arrival = f"2000-05-{i+3:02}T00:00:00Z"
        database.save_market_snapshot(db_path, "forex", symbol, "ecb", 1.5, "ZZZ",
                                      {**payload, "fetched_at": arrival}, recorded_at=arrival)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(refresh, range(8)))
    assert database.get_market_history(db_path, "forex", symbol, as_of="2000-05-01T00:00:00Z") == []
    assert database.get_market_history(db_path, "forex", symbol, as_of="2000-05-12T00:00:00Z") == [
        {"price": 1.5, "quote_ccy": "ZZZ", "source": "ecb", "created_at": "2000-05-02T00:00:00+00:00"}]
    with database.get_db(db_path) as connection:
        stored = connection.execute("SELECT COUNT(*) AS n FROM market_snapshots WHERE asset_type=? AND symbol=?",
                                    ("forex", symbol)).fetchone()["n"]
    assert stored == 2
