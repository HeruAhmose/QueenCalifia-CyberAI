"""Long-running state stays limited, and saving many records stays fast and complete."""
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from api.gateway import SlidingWindowRateLimiter
from core import database
from core.bounded import BoundedDict
from core.tamerian_mesh import TamerianSecurityMesh, ThreatIndicator as MeshIndicator, ThreatSeverity
from engines import sigma_rules, zero_day_predictor
from engines.threat_intel_auto import CVERecord, FeedFormat, ThreatFeed, ThreatIndicator, ThreatIntelEngine
from engines.vulnerability_engine import ScanJob, ScanJobManager


def test_bounded_dict_forgets_the_entry_used_longest_ago():
    dropped = []
    d = BoundedDict(2, list, lambda k, v: dropped.append((k, v)))
    d["a"].append(1)
    d["b"].append(2)
    d["a"].append(3)          # "a" is now the most recently used
    d["c"].append(4)
    assert dict(d.items()) == {"a": [1, 3], "c": [4]} and dropped == [("b", [2])]
    assert d.get("a") == [1, 3]   # reading counts too, so "c" goes next
    d["e"]
    assert list(d) == ["a", "e"]
    assert "b" not in d and d.get("b") is None and len(d) == 2


def test_bounded_dict_without_factory_and_with_a_bad_limit():
    with pytest.raises(KeyError):
        BoundedDict(1)["missing"]
    with pytest.raises(ValueError):
        BoundedDict(0)


def test_rate_limiter_forgets_idle_callers_but_never_an_active_limit(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(time, "time", lambda: now[0])
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    limiter = SlidingWindowRateLimiter(window_seconds=60)
    for i in range(500):
        assert limiter.is_allowed(f"10.0.{i // 250}.{i % 250}", 5)
    assert limiter.is_allowed("steady", 2)
    now[0] += 50
    assert limiter.is_allowed("steady", 2)
    assert [limiter.is_allowed("busy", 2) for _ in range(3)] == [True, True, False]
    now[0] += 15               # the 500 have expired, "busy" has not, and "steady" has one of each
    assert not limiter.is_allowed("busy", 2)
    assert set(limiter._hits) == {"busy", "steady"}
    assert [limiter.is_allowed("steady", 2) for _ in range(2)] == [True, False]


def _indicator(i, **kw):
    return ThreatIndicator(indicator_id=f"i{i}", value=f"http://x{i}.example", indicator_type="url",
                           confidence=0.8, severity="high", sources=["t"], **kw)


@pytest.fixture
def intel(tmp_path):
    engine = ThreatIntelEngine(db_path=str(tmp_path / "intel.db"))
    engine.opened = 0
    connect = engine._connect

    def counted():
        engine.opened += 1
        return connect()
    engine._connect = counted
    return engine


def _rows(engine, table="threat_indicators"):
    conn = sqlite3.connect(engine.db_path)
    try:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        conn.close()


def test_many_indicators_are_saved_on_one_connection(intel):
    assert intel.bulk_ingest([_indicator(i) for i in range(2500)]) == 2500
    assert intel.opened == 1 and _rows(intel) == 2500
    intel.apply_decay_all()
    assert intel.opened == 2
    intel.ingest_indicator(_indicator("single"))
    assert intel.opened == 3 and _rows(intel) == 2501


def test_an_error_part_way_keeps_what_was_read_before_it(intel):
    with pytest.raises(AttributeError):
        intel.bulk_ingest([_indicator(1), _indicator(2), None, _indicator(3)])
    assert _rows(intel) == 2 and intel._batch_conn is None
    intel.ingest_cve(CVERecord(cve_id="CVE-2026-0001", description="d", cvss_score=5.0, severity="medium"))
    assert _rows(intel, "threat_cves") == 1


def test_a_whole_feed_is_saved_on_one_connection(intel):
    feed = ThreatFeed(feed_id="kev", name="kev", source_url="https://example.test", feed_format=FeedFormat.JSON,
                      parser_config={"kind": "cisa_kev"})
    body = '{"vulnerabilities": [' + ",".join(f'{{"cveID": "CVE-2026-{i:04}"}}' for i in range(300)) + "]}"
    intel._http_get = lambda url, headers=None: ("application/json", body)
    assert intel._fetch_and_parse_feed(feed)["cves"] == 300
    assert intel.opened == 1 and _rows(intel, "threat_cves") == 300


def test_indicator_count_matches_a_recount():
    mesh = TamerianSecurityMesh()
    for i in range(50):        # 30 different ones, 20 of them sent again
        mesh.add_ioc(MeshIndicator(indicator_type="ip", value=f"203.0.113.{i % 30}", confidence=0.9,
                                   severity=ThreatSeverity.LOW, source="t"))
    assert mesh.stats["iocs_active"] == sum(not i.is_expired for i in mesh.ioc_database.values()) == 30


def test_predictor_state_is_limited(monkeypatch):
    monkeypatch.setattr(zero_day_predictor, "MAX_TRACKED", 20)
    predictor = zero_day_predictor.ZeroDayPredictor()
    for i in range(200):
        predictor.analyze_event({"event_type": "process_start", "source_ip": f"10.0.0.{i}", "asset_id": f"h{i}",
                                 "process_name": "p", "parent_process": "x", "bytes_out": 5, "payload": "a" * 40})
    for table in (predictor.anomaly_streams, predictor.entropy_history, predictor.genomes):
        assert len(table) == 20


def test_predictor_keeps_a_busy_computer_and_counts_campaign_signals_for_a_day(monkeypatch):
    monkeypatch.setattr(zero_day_predictor, "MAX_TRACKED", 5)
    predictor, now = zero_day_predictor.ZeroDayPredictor(), [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    monkeypatch.setattr(zero_day_predictor, "_utcnow_dt", lambda: now[0])
    counts = []
    for i in range(30):
        for asset in ("busy", f"h{i}"):
            predictor.analyze_event({"event_type": "process_start", "asset_id": asset, "process_name": "p"})
        now[0] += timedelta(hours=7)
        found = predictor._layer5_strategic_forecast({"event_type": "package_audit", "typosquat_score": 0.9})
        counts += [s["recent_signal_count"] for s in found]
    assert predictor.genomes["busy"].sample_count == 30
    assert counts and max(counts) == 4     # one every 7 hours


def test_finished_scan_jobs_leave_memory_but_running_ones_stay():
    engine = SimpleNamespace(persist_scan_job=lambda **kw: None, executor=SimpleNamespace(submit=lambda *a: None))
    jobs = ScanJobManager(engine, max_scans_per_minute=5)
    for i in range(1100):
        jobs._jobs[str(i)] = ScanJob(scan_id=str(i), target="t", scan_type="quick")
        jobs._jobs[str(i)].status = "running" if i < 10 else "completed"
    new = jobs.submit("127.0.0.1", "quick")["scan_id"]
    assert len(jobs._jobs) == 1000 and new in jobs._jobs
    assert all(str(i) in jobs._jobs for i in range(10)) and "10" not in jobs._jobs and "1099" in jobs._jobs


@pytest.mark.parametrize("query,index", [
    ("SELECT content FROM turns WHERE session_id='s' ORDER BY id DESC LIMIT 12", "turns_session_id (session_id=?)"),
    ("SELECT data_json FROM source_cache WHERE source_id='a' AND query_key='b' ORDER BY fetched_at DESC,id DESC LIMIT 1",
     "source_cache_lookup (source_id=? AND query_key=?)"),
    ("SELECT price FROM market_snapshots WHERE asset_type='a' AND symbol='b' AND created_at<='c' "
     "ORDER BY created_at DESC,id DESC LIMIT 5", "market_snapshots_lookup (asset_type=? AND symbol=? AND created_at<?)"),
])
def test_frequent_lookups_use_an_index(tmp_path, query, index):
    path = tmp_path / "qc.db"
    database.init_db(path)
    with database.get_db(path) as c:
        plan = " ".join(str(row[3]) for row in c.execute("EXPLAIN QUERY PLAN " + query).fetchall())
    assert index in plan and "TEMP B-TREE" not in plan


@pytest.mark.parametrize("key,expected,value,result", [
    ("F|contains", ["abc", "xyz"], "--XYZ--", True),
    ("F|contains", ["abc", "xyz"], "nothing", False),
    ("F|contains|all", ["abc", "xyz"], "xyz ABC", True),
    ("F|contains|all", ["abc", "xyz"], "abc", False),
    ("F|startswith", ["ab", "cd"], "CDE", True),
    ("F|startswith", ["ab", "cd"], "xcd", False),
    ("F|endswith", ["ab", "cd"], "xCD", True),
    ("F|endswith", ["ab", "cd"], "cdx", False),
    ("F", ["ab", "cd"], "CD", True),
    ("F", ["ab", "cd"], "cde", False),
    ("F", ["a*", "cd"], "abc", True),
    ("F|startswith|all", ["a", "ab"], "abc", True),
    ("F|contains|all", ["abc", "xyz"], ["has abc", "has xyz"], True),
])
def test_sigma_word_lists(key, expected, value, result):
    node = sigma_rules._field_node(key, expected)
    assert node(sigma_rules.Record({"F": value})) is result
    assert node(sigma_rules.Record({}, frozenset())) is None
