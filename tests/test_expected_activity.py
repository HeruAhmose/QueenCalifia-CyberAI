"""Approved computers are recorded, not hidden, and only for what their role explains."""
import pytest

from core.tamerian_mesh import TamerianSecurityMesh
from engines.expected_activity import ExpectedActivity
from engines.log_intake import LogIntake
from tests.test_log_intake import calls, conn, fetched, ids, rpc, zeek

SPREAD = [conn(i * 20, dst=f"10.0.1.{i}", port=445) for i in range(1, 13)]
SCAN = [conn(i, "REJ", dst="10.0.1.1", port=1000 + i) for i in range(25)]
SERVICE = [rpc("svcctl", "CreateServiceW")]


def run(records, **settings):
    mesh = TamerianSecurityMesh()
    result = LogIntake(mesh, ExpectedActivity(settings)).ingest("zeek", records)
    mesh.executor.shutdown(wait=False)
    return result


@pytest.mark.parametrize("setting,records,rule,pattern", [
    ("QC_EXPECTED_BACKUP", SPREAD, "SIG-NET-014", "smb_spread"),
    ("QC_EXPECTED_SCANNERS", SCAN, "SIG-NET-012", "port_scan"),
    ("QC_EXPECTED_MANAGEMENT", SERVICE, "SIG-NET-015", "remote_service"),
])
def test_an_approved_computer_is_recorded_instead_of_alerted(setting, records, rule, pattern):
    assert rule in ids(run(records))
    for entry in ("10.0.0.5", "10.0.0.0/24", "192.0.2.1, 10.0.0.5"):
        result = run(records, **{setting: entry})
        assert rule not in ids(result)
        assert [(e["pattern"], e["source_ip"]) for e in result["expected_activity"]] == [(pattern, "10.0.0.5")]
        assert result["expected_activity_total"] == 1 and not result["attack_chains"]
    assert rule in ids(run(records, **{setting: "10.0.0.6"}))


@pytest.mark.parametrize("setting,records,rule", [
    ("QC_EXPECTED_BACKUP", SCAN, "SIG-NET-012"), ("QC_EXPECTED_BACKUP", SERVICE, "SIG-NET-015"),
    ("QC_EXPECTED_SCANNERS", SERVICE, "SIG-NET-015"), ("QC_EXPECTED_MANAGEMENT", SCAN, "SIG-NET-012"),
    ("QC_EXPECTED_SCANNERS", calls(60), "SIG-NET-010"), ("QC_EXPECTED_MANAGEMENT", [fetched()], "SIG-NET-018"),
])
def test_a_role_excuses_nothing_else(setting, records, rule):
    assert rule in ids(run(records, **{setting: "10.0.0.5"}))


def test_zeek_scan_notices_follow_the_scanner_list():
    notice = [zeek("notice", note="Scan::Port_Scan", msg="10.0.0.5 scanned")]
    assert "zeek:Scan::Port_Scan" in ids(run(notice))
    result = run(notice, QC_EXPECTED_SCANNERS="10.0.0.5")
    assert not ids(result) and result["expected_activity_total"] == 1


@pytest.mark.parametrize("entry", ["10.0.0.0/8", "0.0.0.0/0", "10.0.0.0/23", "fd00::/48", "backup01", "10.0.0.5/24"])
def test_a_wide_or_wrong_entry_is_refused_and_reported(entry):
    result = run(SPREAD, QC_EXPECTED_BACKUP=entry)
    assert "SIG-NET-014" in ids(result) and len(result["expected_activity_errors"]) == 1


def test_settings_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("QC_EXPECTED_BACKUP", "10.0.0.5")
    mesh = TamerianSecurityMesh()
    assert LogIntake(mesh).ingest("zeek", SPREAD)["expected_activity_total"] == 1
