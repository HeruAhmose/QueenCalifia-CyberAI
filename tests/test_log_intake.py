"""Raw security logs in, detections out. Every rule has a firing and a quiet case.

The records are inert text. Nothing here runs a command.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from core.tamerian_mesh import SecurityEvent, TamerianSecurityMesh, ThreatCategory as C
from engines.log_intake import INTAKE_SIGNATURES, LogIntake

NOW = datetime.now(timezone.utc).replace(microsecond=0)
T0 = NOW - timedelta(hours=2)


@pytest.fixture
def intake():
    mesh = TamerianSecurityMesh()
    yield LogIntake(mesh)
    mesh.executor.shutdown(wait=False)


def at(seconds=0):
    return (T0 + timedelta(seconds=seconds)).isoformat()


def ids(result):
    return {d["signature_id"] for d in result["detections"]}


def ssh(seconds, user, ip="203.0.113.9", ok=False, host="web1"):
    verb = "Accepted password for" if ok else "Failed password for"
    return f"{at(seconds)} {host} sshd[812]: {verb} {user} from {ip} port 50122 ssh2"


def win(event_id, data, channel="Security", seconds=0, host="PC1"):
    return {"EventID": event_id, "Channel": channel, "TimeCreated": at(seconds), "Computer": host, "EventData": data}


def sysmon(event_id, data, **kw):
    return win(event_id, data, channel="Microsoft-Windows-Sysmon/Operational", **kw)


def aws(name, **fields):
    return {"eventName": name, "eventTime": at(), "sourceIPAddress": "198.51.100.4", "recipientAccountId": "111122223333",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/a"}, **fields}


def login(kind="IAMUser", mfa="Yes", result="Success"):
    return aws("ConsoleLogin", userIdentity={"type": kind, "arn": "arn:x"},
               responseElements={"ConsoleLogin": result}, additionalEventData={"MFAUsed": mfa})


def ingress(cidr, low, high):
    return aws("AuthorizeSecurityGroupIngress", requestParameters={"ipPermissions": {"items": [
        {"ipProtocol": "tcp", "fromPort": low, "toPort": high, "ipRanges": {"items": [{"cidrIp": cidr}]}, "ipv6Ranges": {}}]}})


def attach(policy, **extra):
    return aws("AttachUserPolicy", requestParameters={"policyArn": "arn:aws:iam::aws:policy/" + policy}, **extra)


def entra(seconds=0, code=0, risk="none", lat=None, lon=None, user="a@example.com"):
    return {"createdDateTime": at(seconds), "userPrincipalName": user, "ipAddress": "198.51.100.7",
            "status": {"errorCode": code}, "riskLevelDuringSignIn": risk,
            "location": {"geoCoordinates": {"latitude": lat, "longitude": lon}}}


def proc(command, image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", parent=r"C:\Windows\explorer.exe", **kw):
    return win(4688, {"NewProcessName": image, "ParentProcessName": parent, "CommandLine": command}, **kw)


def push(seconds):
    return {"eventType": "user.mfa.okta_verify.deny_push", "published": at(seconds), "outcome": {"result": "SUCCESS"},
            "actor": {"alternateId": "a@example.com"}, "client": {"ipAddress": "198.51.100.8"}}


ADMINS, USERS = {"TargetSid": "S-1-5-32-544"}, {"TargetSid": "S-1-5-32-545"}
B64 = "QQ" * 12
LSASS = r"C:\Windows\system32\lsass.exe"
BACKUP_DELETE = "wbadmin delete catalog -quiet"
CASES = [
    ("SIG-IDN-001", "linux_auth", [ssh(i, "root") for i in range(11)], [ssh(i * 20, "root") for i in range(11)]),
    ("SIG-IDN-002", "entra_signin", [entra(0, lat=40.7, lon=-74.0), entra(3600, lat=35.7, lon=139.7)],
     [entra(0, lat=40.7, lon=-74.0), entra(3600, lat=39.9, lon=-75.2)]),
    ("SIG-IDN-004", "linux_auth", [ssh(i * 30, f"u{i}") for i in range(10)], [ssh(i * 30, "same") for i in range(10)]),
    ("SIG-IDN-005", "linux_auth", [ssh(i * 30, "jo") for i in range(5)] + [ssh(200, "jo", ok=True)],
     [ssh(i * 30, "jo") for i in range(5)] + [ssh(200, "ann", ok=True)]),
    ("SIG-IDN-006", "okta", [push(i * 60) for i in range(5)], [push(i * 300) for i in range(5)]),
    ("SIG-IDN-007", "windows", [win(4732, ADMINS)], [win(4732, USERS)]),
    ("SIG-IDN-008", "entra_signin", [entra(risk="high")], [entra(risk="low")]),
    ("SIG-END-001", "windows", [proc("powershell -c x", parent=r"C:\Office\WINWORD.EXE")], [proc("powershell -c x")]),
    ("SIG-END-003", "windows", [proc("ntdsutil snapshot", image="ntdsutil.exe")], [proc("dir", image="cmd.exe")]),
    ("SIG-END-005", "windows", [win(1102, {})], [win(1102, {}, channel="Application")]),
    ("SIG-END-006", "windows", [proc(f"powershell -enc {B64}")],
     [proc("powershell -ExecutionPolicy Bypass -File C:\\backupscripts\\nightlyrun.ps1")]),
    ("SIG-END-007", "windows", [proc(BACKUP_DELETE, image="wbadmin.exe")], [proc("wbadmin get versions", image="wbadmin.exe")]),
    ("SIG-END-008", "windows", [sysmon(10, {"SourceImage": r"C:\Users\a\x.exe", "TargetImage": LSASS, "GrantedAccess": "0x1410"})],
     [sysmon(10, {"SourceImage": r"C:\Users\a\x.exe", "TargetImage": LSASS, "GrantedAccess": "0x1000"}),
      sysmon(10, {"SourceImage": r"C:\Windows\System32\svchost.exe", "TargetImage": LSASS, "GrantedAccess": "0x1410"})]),
    ("SIG-END-009", "windows", [win(7045, {"ImagePath": r"C:\Users\Public\a.exe"}, channel="System")],
     [win(7045, {"ImagePath": r"C:\Program Files\App\svc.exe"}, channel="System")]),
    ("SIG-CLD-001", "cloudtrail", [aws("StopLogging")], [aws("StopLogging", errorCode="AccessDenied"), aws("StartLogging")]),
    ("SIG-CLD-002", "cloudtrail", [login("Root")], [login("IAMUser"), login("Root", result="Failure")]),
    ("SIG-CLD-003", "cloudtrail", [login(mfa="No")], [login(mfa="Yes"), login("AssumedRole", mfa="No")]),
    ("SIG-CLD-004", "cloudtrail", [ingress("0.0.0.0/0", 20, 25)], [ingress("0.0.0.0/0", 443, 443), ingress("10.0.0.0/8", 22, 22)]),
    ("SIG-CLD-005", "cloudtrail", [attach("AdministratorAccess")],
     [attach("ReadOnlyAccess"), attach("AdministratorAccess", errorCode="AccessDenied")]),
]


@pytest.mark.parametrize("rule,fmt,bad,quiet", CASES, ids=[c[0] for c in CASES])
def test_rule_fires_on_raw_logs_and_stays_quiet_otherwise(rule, fmt, bad, quiet):
    for records, expected in ((bad, True), (quiet, False)):
        mesh = TamerianSecurityMesh()
        result = LogIntake(mesh).ingest(fmt, records)
        mesh.executor.shutdown(wait=False)
        assert result["rejected"] == 0
        assert (rule in ids(result)) is expected


def test_every_new_rule_is_covered_and_ids_do_not_collide():
    assert set(INTAKE_SIGNATURES) <= {c[0] for c in CASES}
    assert not set(INTAKE_SIGNATURES) & set(TamerianSecurityMesh().signature_rules)
    assert all(rule["mitre"] for rule in INTAKE_SIGNATURES.values())


def test_rejected_and_ignored_records_are_counted_not_hidden(intake):
    future = (NOW + timedelta(days=9)).isoformat()
    result = intake.ingest("linux_auth", [
        "garbage", 7, f"{future} web1 sshd[1]: Failed password for a from 203.0.113.9 port 1 ssh2",
        f"{at()} web1 cron[1]: job started", ssh(0, "a")])
    assert (result["received"], result["rejected"], result["ignored"], result["events"]) == (5, 3, 1, 1)
    assert [r["index"] for r in result["rejected_records"]] == [0, 1, 2]


def test_remote_user_cannot_forge_the_source_address(intake):
    intake.ingest("linux_auth", [
        f"{at()} web1 sshd[1]: Failed password for invalid user x from 10.0.0.1 port 22 from 203.0.113.9 port 50 ssh2"])
    assert intake.mesh.event_buffer[-1].source_ip == "203.0.113.9"


def test_traditional_syslog_date_uses_the_latest_past_year(intake):
    early = datetime(2027, 1, 2, tzinfo=timezone.utc)
    intake.ingest("linux_auth", ["Dec 31 23:59:00 web1 sshd[1]: Failed password for a from 203.0.113.9 port 1 ssh2"], now=early)
    assert intake.mesh.event_buffer[-1].timestamp == datetime(2026, 12, 31, 23, 59, tzinfo=timezone.utc)


def test_out_of_order_and_split_batches_still_count(intake):
    records = [ssh(i, "root") for i in range(11)]
    assert "SIG-IDN-001" in ids(intake.ingest("linux_auth", records[::-1]))
    other = [ssh(i, "root", ip="203.0.113.77") for i in range(11)]
    assert "SIG-IDN-001" not in ids(intake.ingest("linux_auth", other[:6]))
    assert "SIG-IDN-001" in ids(intake.ingest("linux_auth", other[6:]))


@pytest.mark.parametrize("hours,lat,lon,expected", [
    (1, 35.7, 139.7, True),       # New York to Tokyo in an hour
    (16, 35.7, 139.7, False),     # the same trip with time to fly
    (1 / 60, 39.9, -75.2, False),  # a nearby city a minute later: IP-location error
])
def test_travel_needs_both_distance_and_speed(intake, hours, lat, lon, expected):
    result = intake.ingest("entra_signin", [
        entra(-20 * 3600, lat=40.7, lon=-74.0), entra((hours - 20) * 3600, lat=lat, lon=lon)])
    assert result["events"] == 2
    assert ("SIG-IDN-002" in ids(result)) is expected


def test_one_attack_is_reported_once_with_repeats_counted(intake):
    result = intake.ingest("linux_auth", [ssh(i, "root") for i in range(40)])
    assert [d["signature_id"] for d in result["detections"]].count("SIG-IDN-001") == 1
    assert result["repeat_detections_suppressed"] > 0


def test_old_slow_failures_are_not_reported_as_a_spike(intake):
    lines = [f"{(NOW - timedelta(days=d)).isoformat()} web1 sshd[1]: Failed password for jo from 203.0.113.9 port 1 ssh2"
             for d in range(20)]
    assert intake.ingest("linux_auth", lines)["detections"] == []


def test_fast_failures_sent_as_plain_events_still_raise_a_spike():
    mesh = TamerianSecurityMesh()
    found = [d["name"] for _ in range(6) for d in mesh.ingest_event(
        SecurityEvent(source_ip="203.0.113.5", event_type="auth_failure"))["detections"]]
    assert "Authentication Failure Spike" in found


def test_unrelated_hosts_are_not_joined_into_one_attack_chain():
    def run(second_host):
        intake = LogIntake(TamerianSecurityMesh())
        second = proc(BACKUP_DELETE, image="wbadmin.exe", host=second_host, seconds=60)
        return [c["pattern"] for c in intake.ingest("windows", [proc(f"powershell -enc {B64}"), second])["attack_chains"]]
    assert run("PC1") == ["Ransomware Kill Chain"]
    assert run("PC2") == []


@pytest.mark.parametrize("fmt,records", [
    ("cloudtrail", [login("Root"), ingress("0.0.0.0/0", 22, 22)]),
    ("cloudtrail", [login("Root"), aws("StopLogging")]),
    ("windows", [proc(f"powershell -enc {B64}"), win(1102, {})]),
])
def test_ransomware_is_not_claimed_without_damage(intake, fmt, records):
    result = intake.ingest(fmt, records)
    assert len(result["detections"]) == 2  # the separate alerts stay
    assert result["attack_chains"] == []


@pytest.mark.parametrize("phases,expected,urgent", [
    ([C.INITIAL_ACCESS, C.EXECUTION, C.DEFENSE_EVASION], None, None),
    ([C.DEFENSE_EVASION, C.IMPACT], "Ransomware Kill Chain", "EMERGENCY: Disconnect"),
    ([C.IMPACT], None, None),
    ([C.INITIAL_ACCESS, C.EXECUTION, C.CREDENTIAL_ACCESS], "Multi-Stage Intrusion", "ISOLATE"),
    ([C.EXECUTION, C.CREDENTIAL_ACCESS, C.LATERAL_MOVEMENT], "APT Lateral Movement Campaign", "ISOLATE"),
    ([C.COLLECTION, C.COMMAND_AND_CONTROL], "Suspected Data Theft Preparation", "ISOLATE"),
    ([C.COLLECTION, C.EXFILTRATION], "Data Exfiltration Campaign", "BLOCK all outbound"),
    ([C.DISCOVERY, C.COLLECTION], None, None),
])
def test_chain_name_claims_only_what_was_seen(phases, expected, urgent):
    mesh = TamerianSecurityMesh()
    for phase in phases:
        event = SecurityEvent(source_ip="203.0.113.5", event_type="test", category=phase)
        found = mesh._run_correlation_pipeline(event, [{"name": "test"}])
    mesh.executor.shutdown(wait=False)
    assert [c["pattern"] for c in found] == ([expected] if expected else [])
    assert [c.kill_chain_phase for c in mesh.active_threats.values()][-1:] == ([expected] if expected else [])
    if expected:
        assert found[0]["severity"].name == "CRITICAL"
        assert found[0]["recommended_actions"][0].startswith(urgent)


def test_route_accepts_attack_text_and_rejects_bad_requests(app_factory):
    client = app_factory(require_api_key=False, mesh=TamerianSecurityMesh()).test_client()
    url = "/api/events/ingest/logs"
    good = client.post(url, json={"format": "windows", "records": [proc(f"powershell -enc {B64} ' OR 1=1 --")]})
    assert good.status_code == 200
    found = good.get_json()["data"]["detections"][0]
    assert (found["signature_id"], found["severity"]) == ("SIG-END-006", "HIGH")
    for body in ({"format": "nope", "records": ["a"]}, {"format": ["windows"], "records": ["a"]}, [], {"format": "okta"},
                 {"format": "okta", "records": []}, {"format": "okta", "records": [{}] * 1001}):
        assert client.post(url, json=body).status_code == 400


def test_route_requires_an_api_key(app_factory):
    client = app_factory(require_api_key=True, mesh=TamerianSecurityMesh()).test_client()
    assert client.post("/api/events/ingest/logs", json={"format": "okta", "records": [{}]}).status_code in (401, 403)
