"""The coverage map counts real rules, and says honestly which logs are arriving."""
import json
import re
import time
from datetime import datetime, timezone

import pytest

from core.tamerian_mesh import TamerianSecurityMesh
from engines import detection_coverage as cov
from engines.log_intake import LogIntake
from engines.shared_intake import SharedIntake
from engines.sigma_rules import BUNDLE_PATH, SigmaRuleSet

BUNDLE = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))["rules"]
KEY = {"X-QC-API-Key": "test-api-key"}


@pytest.fixture
def intake():
    return LogIntake(TamerianSecurityMesh())


def sysmon(**data):
    return {"channel": "Microsoft-Windows-Sysmon/Operational", "event_id": 1, "computer_name": "pc1",
            "TimeCreated": datetime.now(timezone.utc).isoformat(), "event_data": data}


def test_every_rule_is_counted_once_and_matches_the_bundle(intake):
    page = cov.coverage(intake.mesh.signature_rules, {})
    assert page["sigma_rules"] == len(BUNDLE) and page["rules"] == len(BUNDLE) + len(intake.mesh.signature_rules)
    expected = {t for r in BUNDLE for t in r["techniques"]} | {t for r in intake.mesh.signature_rules.values() for t in r["mitre"]}
    assert page["techniques"] == len(expected) == len({t["id"] for x in page["tactics"] for t in x["techniques"]})
    assert sum(s["rules"] for s in page["sources"]) == page["rules"]


def test_every_built_in_rule_names_the_log_it_needs(intake):
    assert set(cov.BUILT_IN_SOURCES) == set(intake.mesh.signature_rules)


def test_no_tactic_from_the_rules_is_left_out():
    known = {name for name, _ in cov.TACTICS}
    assert {cov._MERGED.get(t, t) for r in BUNDLE for t in r["tactics"]} <= known


def test_nothing_is_arriving_until_logs_arrive(intake):
    page = cov.coverage(intake.mesh.signature_rules, intake.sources_seen())
    assert page["techniques_with_logs"] == 0 and not any(s["arriving"] for s in page["sources"])


def test_only_the_received_log_counts_as_arriving(intake):
    intake.ingest("windows", [sysmon(Image=r"C:\Windows\notepad.exe", CommandLine="notepad")])
    page = cov.coverage(intake.mesh.signature_rules, intake.sources_seen())
    arriving = {s["name"] for s in page["sources"] if s["arriving"]}
    assert arriving == {"Windows process creation", "Windows sysmon log", "process start events"} & {s["name"] for s in page["sources"]}
    assert 0 < page["techniques_with_logs"] < page["techniques"]


def test_cloud_logs_from_one_provider_do_not_vouch_for_another(intake):
    intake.ingest("cloudtrail", [{"eventTime": datetime.now(timezone.utc).isoformat(), "eventSource": "s3.amazonaws.com",
                                  "eventName": "ListBuckets", "recipientAccountId": "1"}])
    names = {s["name"]: s["arriving"] for s in cov.coverage(intake.mesh.signature_rules, intake.sources_seen())["sources"]}
    assert names["AWS CloudTrail"] and not names["Microsoft 365 audit"] and not names["Google Cloud audit"]


def test_rejected_records_and_old_logs_do_not_count(intake):
    intake.ingest("windows", ["not a record"])
    assert intake.sources_seen() == {}
    intake.ingest("windows", [sysmon(Image="a.exe")])
    later = time.time() + cov.RECENT_SECONDS + 60
    page = cov.coverage(intake.mesh.signature_rules, intake.sources_seen(), now=later)
    assert page["techniques_with_logs"] == 0
    assert any(s["last_received"] for s in page["sources"])


def test_a_damaged_bundle_is_reported_not_hidden(intake):
    page = cov.coverage(intake.mesh.signature_rules, {}, sigma=SigmaRuleSet([], error="Sigma rules unavailable: OSError"))
    assert page["sigma_rules"] == 0 and "unavailable" in page["sigma_error"]


def test_rules_keep_their_author_link_and_licence(intake):
    rules = cov.technique_rules("T1059.001", intake.mesh.signature_rules, {})
    outside = [r for r in rules if not r["built_in"]]
    assert outside and all(r["author"] and r["url"].startswith("https://github.com/SigmaHQ/") and r["license"] for r in outside)
    assert len(outside) == sum("T1059.001" in r["techniques"] for r in BUNDLE)


def test_a_second_worker_reports_what_the_counter_received(tmp_path):
    first, second = (SharedIntake(LogIntake(TamerianSecurityMesh()), tmp_path / "meet") for _ in range(2))
    try:
        assert second.sources_seen() == {} and second._lock_file is None
        first.ingest("windows", [sysmon(Image="a.exe")])
        assert second.sources_seen() == pytest.approx(first.sources_seen())
        assert second._lock_file is None
        first.close()
        assert second.sources_seen() == {}
    finally:
        first.close()
        second.close()


def test_api(app_factory):
    client = app_factory(mesh=TamerianSecurityMesh()).test_client()
    url = "/api/v1/detections/coverage"
    assert client.get(url).status_code in (401, 403)
    page = client.get(url, headers=KEY).get_json()
    assert page["sigma_rules"] == len(BUNDLE) and "score" not in {k for k in page}
    assert client.get(url + "?technique=T1059.001", headers=KEY).get_json()["rules"]
    assert client.get(url + "?technique=T9999", headers=KEY).get_json()["rules"] == []
    assert client.get(url + "?technique=../x", headers=KEY).status_code == 400


def test_random_simulations_are_never_served_as_results(app_factory):
    client = app_factory(mesh=TamerianSecurityMesh()).test_client()
    for path in ("purple-team/heatmap", "blue-team/rules", "blue-team/iocs", "blue-team/soar/playbooks"):
        reply = client.get(f"/api/v1/{path}", headers=KEY)
        assert reply.status_code == 503 and reply.get_json()["error"] == "simulation_only"
        assert not re.search(r"\d", str({k: v for k, v in reply.get_json().items() if k != "message"}))
    assert client.get("/api/v1/purple-team/heatmap").status_code in (401, 403)
