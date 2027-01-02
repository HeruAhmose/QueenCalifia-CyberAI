"""QC OS primary runtime database contract.

SQLite remains the default for local/dev operation. Setting QC_DATABASE_URL to a
postgresql:// or postgres:// URL moves this *primary* state contract to
PostgreSQL without changing the calling surface used by chat, market, forecast,
and identity modules.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple

from core.restricted_database_authority import restricted_authority, restricted_connect_kwargs


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def json_dumps(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)


def sha256(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


def database_url() -> str:
    # Restricted callers must use connect_primary_postgres; never leak the raw
    # configuration to an optional, unqualified connection constructor.
    if restricted_authority() is not None:
        raise RuntimeError("restricted PostgreSQL raw URL held")
    return (os.getenv("QC_DATABASE_URL") or os.getenv("DATABASE_URL") or "").strip()


def database_backend() -> str:
    if restricted_authority() is not None:
        return "postgresql"
    url = database_url()
    if not url:
        return "sqlite"
    if url.startswith(("postgresql://", "postgres://")):
        return "postgresql"
    raise RuntimeError("QC_DATABASE_URL/DATABASE_URL must use postgresql:// or postgres://")


def connect_primary_postgres(**kwargs):
    """Exactly one restricted connection boundary; ordinary modes unchanged."""
    validated = restricted_connect_kwargs()
    try:
        import psycopg
    except ImportError as exc:  # pragma: no cover - packaging guard
        raise RuntimeError("PostgreSQL configured but psycopg is not installed") from exc
    if validated is None:
        return psycopg.connect(database_url(), **kwargs)
    if set(kwargs) - {"row_factory", "connect_timeout", "autocommit"}:
        raise RuntimeError("restricted PostgreSQL connection options held")
    try:
        # Check the effective final explicit libpq arguments without connecting.
        from psycopg.conninfo import conninfo_to_dict, make_conninfo
        if conninfo_to_dict(make_conninfo(**validated)) != validated:
            raise RuntimeError("restricted PostgreSQL authority held")
        return psycopg.connect(**validated, **kwargs)
    except Exception:
        raise RuntimeError("restricted PostgreSQL connection held") from None


class DatabaseBootReceipt(NamedTuple):
    """Nonpersistent evidence of an approved primary DB bootstrap in this process."""
    dialect: str
    required_schema_present: bool
    monotonic_at: float


class DatabaseCursor:
    def __init__(self, raw: Any, dialect: str):
        self.raw = raw
        self.dialect = dialect

    def __getattr__(self, name: str):
        return getattr(self.raw, name)

    @property
    def lastrowid(self):
        if self.dialect == "sqlite":
            return self.raw.lastrowid
        row = self.raw.connection.execute("SELECT LASTVAL() AS id").fetchone()
        return row["id"]


class DatabaseConnection:
    """Small DB-API compatibility facade shared by SQLite and Psycopg 3."""

    def __init__(self, raw: Any, dialect: str):
        self.raw = raw
        self.dialect = dialect

    def __enter__(self) -> "DatabaseConnection":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            if exc_type is None:
                self.raw.commit()
            else:
                self.raw.rollback()
        finally:
            self.raw.close()

    def __getattr__(self, name: str):
        return getattr(self.raw, name)

    def commit(self) -> None:
        self.raw.commit()

    def rollback(self) -> None:
        self.raw.rollback()

    def close(self) -> None:
        self.raw.close()

    def execute(self, sql: str, params: tuple | list = ()):
        if self.dialect == "postgresql":
            sql = _postgres_sql(sql)
        return DatabaseCursor(self.raw.execute(sql, params), self.dialect)

    def executescript(self, script: str):
        if self.dialect == "sqlite":
            return self.raw.executescript(script)
        cursor = None
        for statement in _schema_statements(script):
            cursor = self.raw.execute(_postgres_sql(statement))
        return DatabaseCursor(cursor, self.dialect) if cursor is not None else None


def _postgres_sql(sql: str) -> str:
    """Translate the deliberately small SQLite query surface used by callers."""
    statement = sql.strip()
    if statement.upper() == "BEGIN IMMEDIATE":
        return "SELECT pg_advisory_xact_lock(72427201)"

    statement = statement.replace("?", "%s")

    if re.match(r"(?is)^INSERT\s+OR\s+REPLACE\s+INTO\s+identity_cycle_gate\s*", statement):
        statement = re.sub(r"(?is)^INSERT\s+OR\s+REPLACE\s+INTO", "INSERT INTO", statement, count=1)
        return statement + " ON CONFLICT (id) DO UPDATE SET last_auto_at = EXCLUDED.last_auto_at"

    if re.match(r"(?is)^INSERT\s+OR\s+IGNORE\s+INTO\s+", statement):
        statement = re.sub(r"(?is)^INSERT\s+OR\s+IGNORE\s+INTO\s+", "INSERT INTO ", statement, count=1)
        if " ON CONFLICT " not in statement.upper():
            returning_match = re.search(r"(?is)\s+RETURNING\s+", statement)
            if returning_match:
                idx = returning_match.start()
                statement = statement[:idx] + " ON CONFLICT DO NOTHING" + statement[idx:]
            else:
                statement += " ON CONFLICT DO NOTHING"
    return statement


_RUNTIME_SQLITE_PATHS = {
    "data/qc_os.db": Path("data/qc_os.db"),
    "./data/qc_os.db": Path("data/qc_os.db"),
    "qc_os.db": Path("data/qc_os.db"),
    "data/queen.db": Path("data/queen.db"),
    "./data/queen.db": Path("data/queen.db"),
    "queen.db": Path("data/queen.db"),
    "/var/data/qc_os.db": Path("/var/data/qc_os.db"),
    "/var/data/queen.db": Path("/var/data/queen.db"),
}
_TEST_SQLITE_PATHS: dict[str, Path] = {}


def _resolve_sqlite_path(db_path: Path | str) -> Path:
    """Map logical SQLite identifiers to trusted, non-tainted paths only."""
    raw = os.fspath(db_path)
    if not raw or "\x00" in raw:
        raise ValueError("SQLite database path is empty or invalid")

    test_id = os.getenv("PYTEST_CURRENT_TEST")
    if test_id:
        # Caller input is used only as an opaque dictionary key. The actual path
        # is generated by tempfile and a constant filename, so tainted input can
        # never become a filesystem path component.
        key = f"{test_id}\x00{raw}"
        path = _TEST_SQLITE_PATHS.get(key)
        if path is None:
            path = Path(tempfile.mkdtemp(prefix="qc-primary-db-")) / "primary.db"
            _TEST_SQLITE_PATHS[key] = path
        return path

    configured = (os.getenv("QC_DB_PATH") or "").strip()
    logical = configured if configured else raw
    logical = logical.replace("\\", "/")
    path = _RUNTIME_SQLITE_PATHS.get(logical)
    if path is None:
        raise ValueError(
            "SQLite runtime path is not approved; use data/qc_os.db, data/queen.db, "
            "/var/data/qc_os.db, /var/data/queen.db, or PostgreSQL via QC_DATABASE_URL"
        )
    return path


def get_db(db_path: Path | str) -> DatabaseConnection:
    if database_backend() == "postgresql":
        try:
            from psycopg.rows import dict_row
        except ImportError as exc:  # pragma: no cover - packaging guard
            raise RuntimeError("PostgreSQL configured but psycopg is not installed") from exc
        raw = connect_primary_postgres(row_factory=dict_row)
        return DatabaseConnection(raw, "postgresql")

    path = _resolve_sqlite_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(str(path))
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA journal_mode=WAL")
    raw.execute("PRAGMA foreign_keys=ON")
    return DatabaseConnection(raw, "sqlite")


SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, mode TEXT NOT NULL DEFAULT 'cyber', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS turns (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('user','assistant','system','tool')), content TEXT NOT NULL, tool_name TEXT, tokens_in INTEGER, tokens_out INTEGER, latency_ms INTEGER, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS turns_session_id ON turns (session_id, id);
CREATE TABLE IF NOT EXISTS memories (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, confidence REAL NOT NULL DEFAULT 0.8, source TEXT DEFAULT 'conversation', created_at TEXT NOT NULL, expires_at TEXT, UNIQUE(user_id, key, value));
CREATE TABLE IF NOT EXISTS conversation_memory_assertions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, confidence REAL NOT NULL DEFAULT 0.8, source TEXT NOT NULL DEFAULT 'conversation', created_at TEXT NOT NULL, expires_at TEXT);
CREATE INDEX IF NOT EXISTS conversation_memory_assertions_subject_key_id ON conversation_memory_assertions (user_id, key, id);
CREATE TABLE IF NOT EXISTS trusted_sources (id TEXT PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL, source_type TEXT NOT NULL, confidence_score REAL NOT NULL DEFAULT 0.95, enabled INTEGER NOT NULL DEFAULT 1, last_fetched_at TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS source_cache (id INTEGER PRIMARY KEY AUTOINCREMENT, source_id TEXT NOT NULL, query_key TEXT NOT NULL, data_json TEXT NOT NULL, fetched_at TEXT NOT NULL, expires_at TEXT NOT NULL, hash_sha256 TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS source_cache_lookup ON source_cache (source_id, query_key, fetched_at, id);
CREATE TABLE IF NOT EXISTS market_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, asset_type TEXT NOT NULL, symbol TEXT NOT NULL, source TEXT NOT NULL, price REAL, quote_ccy TEXT, payload_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS market_snapshots_lookup ON market_snapshots (asset_type, symbol, created_at, id);
CREATE TABLE IF NOT EXISTS features (id INTEGER PRIMARY KEY AUTOINCREMENT, symbol TEXT NOT NULL, feature_name TEXT NOT NULL, value REAL NOT NULL, confidence REAL NOT NULL DEFAULT 0.5, source_ids TEXT NOT NULL, computed_at TEXT NOT NULL, promoted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS forecast_runs (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, run_type TEXT NOT NULL, input_json TEXT NOT NULL, output_json TEXT, status TEXT NOT NULL DEFAULT 'pending', baseline_score REAL, new_score REAL, promoted INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, completed_at TEXT);
CREATE TABLE IF NOT EXISTS portfolio_scenarios (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, holdings_json TEXT NOT NULL, strategy_json TEXT, performance_json TEXT, is_paper INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS telemetry_events (id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, payload_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, actor TEXT NOT NULL, target TEXT, detail_json TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identity_proposals (id INTEGER PRIMARY KEY AUTOINCREMENT, lane TEXT NOT NULL CHECK(lane IN ('personal','cyber','market','persona')), kind TEXT NOT NULL, content TEXT NOT NULL, score REAL NOT NULL DEFAULT 0.5, source TEXT, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')), created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identity_reflections (id INTEGER PRIMARY KEY AUTOINCREMENT, content TEXT NOT NULL, source TEXT, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')), created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identity_persona_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, rule_text TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')), created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identity_self_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, note_text TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')), period TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approved_context_reviews (review_id TEXT PRIMARY KEY, review_key TEXT NOT NULL, manifest_json TEXT NOT NULL, review_digest TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('cyber','research','lab')), status TEXT NOT NULL CHECK(status IN ('approved','revoked')), reviewed_at TEXT NOT NULL, revoked_at TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS approved_context_one_active ON approved_context_reviews (mode, review_key) WHERE status='approved';
CREATE TABLE IF NOT EXISTS identity_provider (id INTEGER PRIMARY KEY CHECK(id=1), provider TEXT NOT NULL DEFAULT 'local_symbolic_core', model TEXT, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identity_missions (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, objective TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','in_progress','closed','archived')), created_at TEXT NOT NULL, closed_at TEXT);
CREATE TABLE IF NOT EXISTS identity_findings (id INTEGER PRIMARY KEY AUTOINCREMENT, mission_id INTEGER NOT NULL REFERENCES identity_missions(id), severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical')), summary TEXT NOT NULL, details_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identity_remediation (id INTEGER PRIMARY KEY AUTOINCREMENT, mission_id INTEGER NOT NULL REFERENCES identity_missions(id), package_json TEXT NOT NULL, applied INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, applied_at TEXT);
"""

POSTGRES_SCHEMA = (
    SQLITE_SCHEMA.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
    .replace("mission_id INTEGER NOT NULL REFERENCES", "mission_id BIGINT NOT NULL REFERENCES")
    .replace(" REAL", " DOUBLE PRECISION")
)


# A BEFORE INSERT trigger intentionally receives assertions even when the
# legacy unique-value insert is ignored. Both writes belong to the same
# transaction, including old conversation writers during a writer cutover.
# Nonconversation/identity history is not journaled.
SQLITE_CONVERSATION_MEMORY_JOURNAL_DDL = (
    """CREATE TRIGGER IF NOT EXISTS qc_conversation_memory_assertion
    BEFORE INSERT ON memories
    WHEN NEW.source = 'conversation' AND NEW.user_id <> 'qc_identity'
    BEGIN
        INSERT INTO conversation_memory_assertions
            (user_id,key,value,confidence,source,created_at,expires_at)
        VALUES (NEW.user_id,NEW.key,NEW.value,NEW.confidence,NEW.source,NEW.created_at,NEW.expires_at);
    END""",
)

POSTGRES_CONVERSATION_MEMORY_JOURNAL_DDL = (
    """CREATE OR REPLACE FUNCTION qc_record_conversation_memory_assertion()
    RETURNS trigger LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
    BEGIN
        -- Serialize journal allocation through transaction end so committed
        -- event IDs order assertions, even if transactions overlap.
        PERFORM pg_advisory_xact_lock(72427222);
        INSERT INTO conversation_memory_assertions
            (user_id,key,value,confidence,source,created_at,expires_at)
        VALUES (NEW.user_id,NEW.key,NEW.value,NEW.confidence,NEW.source,NEW.created_at,NEW.expires_at);
        RETURN NEW;
    END;
    $$""",
    """CREATE OR REPLACE TRIGGER qc_conversation_memory_assertion
    BEFORE INSERT ON memories FOR EACH ROW
    WHEN (NEW.source = 'conversation' AND NEW.user_id <> 'qc_identity')
    EXECUTE FUNCTION qc_record_conversation_memory_assertion()""",
)

TRUSTED_SOURCES = (
    ("sec_edgar", "SEC EDGAR", "https://data.sec.gov", "sec_edgar", 0.99),
    ("fred_api", "Federal Reserve FRED", "https://api.stlouisfed.org/fred", "fred", 0.98),
    ("ecb_data", "ECB Data Portal", "https://data-api.ecb.europa.eu", "ecb", 0.97),
    ("coinbase", "Coinbase Exchange", "https://api.exchange.coinbase.com", "crypto_exchange", 0.93),
    ("kraken", "Kraken Exchange", "https://api.kraken.com", "crypto_exchange", 0.92),
    ("nasdaq_data", "Nasdaq Data Link", "https://data.nasdaq.com/api/v3", "nasdaq", 0.96),
)


def _schema_statements(schema: str) -> list[str]:
    return [statement.strip() for statement in schema.split(";") if statement.strip()]


def init_db(db_path: Path | str) -> DatabaseBootReceipt:
    with get_db(db_path) as c:
        # SQLite DDL is transactional only inside an explicit transaction.
        # PostgreSQL takes the existing primary transaction advisory lock.
        c.execute("BEGIN IMMEDIATE")
        schema = POSTGRES_SCHEMA if c.dialect == "postgresql" else SQLITE_SCHEMA
        for statement in _schema_statements(schema):
            c.execute(statement)
        journal_ddl = (POSTGRES_CONVERSATION_MEMORY_JOURNAL_DDL if c.dialect == "postgresql"
                       else SQLITE_CONVERSATION_MEMORY_JOURNAL_DDL)
        for statement in journal_ddl:
            c.execute(statement)
        now = utc_now()
        for source_id, name, base_url, source_type, confidence in TRUSTED_SOURCES:
            c.execute(
                "INSERT OR IGNORE INTO trusted_sources "
                "(id,name,base_url,source_type,confidence_score,enabled,created_at) "
                "VALUES (?,?,?,?,?,1,?)",
                (source_id, name, base_url, source_type, confidence, now),
            )
        dialect = c.dialect
        schema_present = False
        if dialect == "sqlite":
            tables = {row[0] for row in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            schema_present = {"sessions", "turns", "memories", "conversation_memory_assertions", "audit_log"}.issubset(tables)
    # The transaction and connection must have closed successfully before receipt issuance.
    return DatabaseBootReceipt(dialect, schema_present, time.monotonic())


def audit(db_path: Path | str, event_type: str, actor: str, target: str | None = None, detail: dict | None = None) -> None:
    with get_db(db_path) as c:
        c.execute(
            "INSERT INTO audit_log (event_type,actor,target,detail_json,created_at) VALUES (?,?,?,?,?)",
            (event_type, actor, target, json_dumps(detail) if detail else None, utc_now()),
        )


def log_event(db_path: Path | str, category: str, kind: str, subject: str, payload: Any) -> None:
    with get_db(db_path) as c:
        c.execute(
            "INSERT INTO telemetry_events (category,kind,subject,payload_json,created_at) VALUES (?,?,?,?,?)",
            (category, kind, subject, json_dumps(payload), utc_now()),
        )


def _utc_snapshot_time(value: str) -> str:
    """Canonical, seconds-precision UTC timestamp for ingestion and as-of cutoffs."""
    if not isinstance(value, str):
        raise ValueError("snapshot timestamp must be an ISO-8601 UTC time")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("snapshot timestamp must be an ISO-8601 UTC time") from exc
    if parsed.tzinfo is None:
        raise ValueError("snapshot timestamp requires a UTC offset")
    try:
        return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    except (OverflowError, ValueError) as exc:
        raise ValueError("snapshot timestamp outside supported UTC range") from exc


def save_market_snapshot(db_path: Path | str, asset_type: str, symbol: str, source: str, price: float | None, quote_ccy: str | None, payload: dict, *, recorded_at: str | None = None) -> None:
    # A cached result retains the original ingestion timestamp. Serialize the
    # check/insert so two calls cannot make the same observation look newer.
    encoded = json_dumps(payload)
    timestamp = _utc_snapshot_time(recorded_at) if recorded_at is not None else utc_now()
    with get_db(db_path) as c:
        if recorded_at is not None:
            c.execute("BEGIN IMMEDIATE")
            existing = c.execute(
                "SELECT id FROM market_snapshots WHERE asset_type=? AND symbol=? AND source=? AND created_at=? AND payload_json=? LIMIT 1",
                (asset_type, symbol, source, timestamp, encoded),
            ).fetchone()
            if existing:
                return
            # Refreshing an unchanged provider reference must not manufacture
            # another observation. A revised raw value is a distinct receipt.
            observation_id = payload.get("source_observation_id") if asset_type == "forex" and source == "ecb" else None
            if isinstance(observation_id, str) and re.fullmatch(r"[0-9a-f]{64}", observation_id):
                marker = f'%"source_observation_id": "{observation_id}"%'
                matches = c.execute(
                    "SELECT payload_json FROM market_snapshots WHERE asset_type=? AND symbol=? AND source=? AND payload_json LIKE ?",
                    (asset_type, symbol, source, marker),
                ).fetchall()
                for item in matches:
                    try:
                        previous = json.loads(item["payload_json"])
                    except (ValueError, TypeError):
                        continue
                    if isinstance(previous, dict) and previous.get("source_observation_id") == observation_id and previous.get("quote_convention") == MARKET_FX_QUOTE_CONVENTION:
                        return
        c.execute(
            "INSERT INTO market_snapshots (asset_type,symbol,source,price,quote_ccy,payload_json,created_at) VALUES (?,?,?,?,?,?,?)",
            (asset_type, symbol, source, price, quote_ccy, encoded, timestamp),
        )


MARKET_FX_QUOTE_CONVENTION = "ecb_quote_per_base_v2"


def get_market_history(db_path: Path | str, asset_type: str, symbol: str, limit: int = 24, *, as_of: str | None = None) -> list[dict]:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 5000:
        raise ValueError("history limit outside supported range")
    now = utc_now()
    cutoff = _utc_snapshot_time(as_of) if as_of is not None else now
    if cutoff > now:
        raise ValueError("history cutoff cannot be in the future")
    with get_db(db_path) as c:
        if asset_type == "forex":
            # Legacy ECB observations may carry inverted units. Preserve them
            # for audit, but require explicit reviewed convention before use.
            if not re.fullmatch(r"[A-Z]{3}/[A-Z]{3}", symbol):
                return []
            base, quote = symbol.split("/")
            if (base == "EUR") == (quote == "EUR"):
                return []
            marker = f'%"quote_convention": "{MARKET_FX_QUOTE_CONVENTION}"%'
            rows = c.execute(
                "SELECT price,quote_ccy,source,created_at,payload_json FROM market_snapshots "
                "WHERE asset_type=? AND symbol=? AND source='ecb' AND quote_ccy=? AND created_at<=? AND payload_json LIKE ? "
                "ORDER BY created_at DESC,id DESC LIMIT ?",
                (asset_type, symbol, quote, cutoff, marker, 5000),
            ).fetchall()
            verified = []
            for r in rows:
                try:
                    payload = json.loads(r["payload_json"])
                except (ValueError, TypeError):
                    continue
                if not isinstance(payload, dict) or payload.get("quote_convention") != MARKET_FX_QUOTE_CONVENTION or payload.get("base_ccy") != base or payload.get("quote_ccy") != quote or payload.get("symbol") != symbol:
                    continue
                verified.append({k: r[k] for k in ("price", "quote_ccy", "source", "created_at")})
                if len(verified) == limit:
                    break
            return list(reversed(verified))
        rows = c.execute(
            "SELECT price,quote_ccy,source,created_at FROM market_snapshots "
            "WHERE asset_type=? AND symbol=? AND created_at<=? ORDER BY created_at DESC,id DESC LIMIT ?",
            (asset_type, symbol, cutoff, limit),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]
