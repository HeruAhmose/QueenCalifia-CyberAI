"""The ten log sources, read from real published samples, and their OCSF form."""
from __future__ import annotations

import copy
import json
import random
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from core.tamerian_mesh import TamerianSecurityMesh
from engines.log_fields import LogRecordError
from engines.log_intake import PARSERS, LogIntake
from engines.log_sources import _cisco_asa, _gcp_audit, _m365_audit, _suricata, _zeek
from tests.ocsf_check import ocsf_errors
from tests.test_log_intake import CASES, asa, at, entra, gcp, ids, ingress, m365, opened

FIXTURES = Path(__file__).parent / "fixtures" / "log_sources"
REAL = {fmt: samples for name in ("real-samples.json", "windows-samples.json")
        for fmt, samples in json.loads((FIXTURES / name).read_text(encoding="utf-8"))["samples"].items()}
SAMPLES = [pytest.param(fmt, s["records"], s["expect"], id=f"{fmt}-{s['from'].rsplit('/', 1)[-1]}") for fmt in REAL for s in REAL[fmt]]
NOW = datetime.now(timezone.utc)
ZEEK_CONN = {"_path": "conn", "ts": 1617105592.97, "id.orig_h": "192.0.2.1", "id.orig_p": 5000, "id.resp_h": "192.0.2.2",
             "id.resp_p": 443, "proto": "tcp", "service": "ssl", "conn_state": "SF", "orig_bytes": 10, "resp_bytes": 20}
EVE = {"timestamp": "2026-01-01T00:00:00.000000+0000", "src_ip": "192.0.2.1", "src_port": 5000, "dest_ip": "192.0.2.2",
       "dest_port": 80, "proto": "TCP"}


def run(fmt, records, **kw):
    mesh = TamerianSecurityMesh()
    result = LogIntake(mesh).ingest(fmt, copy.deepcopy(records), **kw)
    mesh.executor.shutdown(wait=False)
    return result


def own(result):
    """Findings from these readers. The SigmaHQ rules have tests of their own."""
    found = {d["signature_id"] or d["name"] for d in result["detections"]}
    return {i for i in found if not i.startswith("sigma:")}


@pytest.mark.parametrize("fmt,records,expected", SAMPLES)
def test_real_samples_are_read_alert_as_expected_and_form_valid_ocsf(fmt, records, expected):
    result = run(fmt, records, include_ocsf=True)
    assert result["rejected_records"] == []
    assert own(result) == set(expected)
    assert len(result["ocsf_events"]) == result["events"] > 0
    assert [e for record in result["ocsf_events"] for e in ocsf_errors(record)] == []


def test_real_windows_attacks_match_the_sigma_rules():
    for sample in REAL["windows"]:
        result = run("windows", sample["records"])
        assert {d["name"] for d in result["detections"] if d["signature_id"].startswith("sigma:")} == set(sample["sigma"])


def test_zeek_housekeeping_without_a_time_is_ignored_but_a_broken_record_is_rejected():
    result = run("zeek", [{"_path": "loaded_scripts", "name": "/x.zeek"}, {k: v for k, v in ZEEK_CONN.items() if k != "ts"}])
    assert (result["ignored"], result["rejected"]) == (1, 1)


def test_ten_sources_are_supported_and_every_rule_case_forms_valid_ocsf():
    assert len(PARSERS) == 10
    assert set(REAL) == set(PARSERS)
    seen = set()
    for _, fmt, bad, quiet in CASES:
        result = run(fmt, bad + quiet, include_ocsf=True)
        assert [e for record in result["ocsf_events"] for e in ocsf_errors(record)] == []
        seen.add(fmt) if result["ocsf_events"] else None
    assert {"linux_auth", "windows", "cloudtrail", "entra_signin", "okta", "m365_audit", "gcp_audit", "cisco_asa", "zeek"} == seen


def test_a_port_without_an_address_is_left_out_of_ocsf():
    record, = run("zeek", [{**ZEEK_CONN, "id.orig_h": "unreadable"}], include_ocsf=True)["ocsf_events"]
    assert ocsf_errors(record) == []
    assert ("src_endpoint" in record, record["dst_endpoint"]["port"]) == (False, 443)


def test_the_ocsf_checker_can_fail():
    good = run("zeek", [ZEEK_CONN], include_ocsf=True)["ocsf_events"][0]
    assert ocsf_errors(good) == []
    for change in ({"made_up": 1}, {"time": "noon"}, {"type_uid": 1}, {"class_uid": 12}, {"severity_id": 77}):
        assert ocsf_errors({**good, **change})
    assert ocsf_errors({k: v for k, v in good.items() if k != "metadata"})
    assert ocsf_errors({k: v for k, v in good.items() if k not in ("src_endpoint", "dst_endpoint")})


@pytest.mark.parametrize("number,text,source,target,state", [
    ("302013", "Built inbound TCP connection 9 for outside:192.0.2.1/5000 (192.0.2.1/5000) to inside:10.0.0.2/80 (203.0.113.2/80)",
     ("192.0.2.1", 5000), ("10.0.0.2", 80), "opened"),
    ("302013", "Built outbound TCP connection 9 for outside:192.0.2.1/443 (192.0.2.1/443) to inside:10.0.0.2/5000 (203.0.113.2/5000)",
     ("10.0.0.2", 5000), ("192.0.2.1", 443), "opened"),
    ("302014", "Teardown TCP connection 9 for outside:192.0.2.1/5000 to inside:10.0.0.2/80 duration 0:00:01 bytes 77 TCP FINs -1 -1",
     ("192.0.2.1", 5000), ("10.0.0.2", 80), "closed"),
    ("302016", "Teardown UDP connection 9 for outside:192.0.2.1/67 to NP Identity Ifc:10.0.0.2/68 duration 0:58:46 bytes 77",
     ("192.0.2.1", 67), ("10.0.0.2", 68), "closed"),
    ("106001", "Inbound TCP connection denied from 192.0.2.1/5000 to 10.0.0.2/80 flags SYN  on interface outside",
     ("192.0.2.1", 5000), ("10.0.0.2", 80), "denied"),
    ("106006", "Deny inbound UDP from 192.0.2.1/5000 to 10.0.0.2/80 on interface outside",
     ("192.0.2.1", 5000), ("10.0.0.2", 80), "denied"),
    ("106015", "Deny TCP (no connection) from 192.0.2.1/5000 to 10.0.0.2/80 flags RST  on interface outside",
     ("192.0.2.1", 5000), ("10.0.0.2", 80), "denied"),
    ("106023", 'Deny tcp src v1:outside:192.0.2.1/5000 dst inside:10.0.0.2/80 type 3, code 0, by access-group "a" [0x0, 0x0]',
     ("192.0.2.1", 5000), ("10.0.0.2", 80), "denied"),
    ("106023", 'Deny tcp src outside:2001:db8::1/5000(DOM\\u) dst inside:2001:db8::2/80 by access-group "a" [0x0, 0x0]',
     ("2001:db8::1", 5000), ("2001:db8::2", 80), "denied"),
    ("106100", "access-list a permitted tcp outside/192.0.2.1(5000) -> inside/10.0.0.2(80) hit-cnt 1 first hit [0x0, 0x0]",
     ("192.0.2.1", 5000), ("10.0.0.2", 80), "allowed"),
    ("710005", "UDP request discarded from 192.0.2.1/5000 to outside:10.0.0.2/80", ("192.0.2.1", 5000), ("10.0.0.2", 80), "denied"),
])
def test_asa_traffic_keeps_direction_addresses_and_ports(number, text, source, target, state):
    event, = _cisco_asa(asa(number, text), NOW)
    assert ((event.source_ip, event.source_port), (event.dest_ip, event.dest_port)) == (source, target)
    assert (event.raw_data["state"], event.raw_data["host"]) == (state, "fw1")


def test_asa_host_names_stand_in_for_addresses():
    event, = _cisco_asa(asa("106015", "Deny TCP (no connection) from pc1.example/5000 to srv.example/80 flags RST  on interface a"), NOW)
    assert (event.source_ip, event.raw_data["source_name"], event.raw_data["dest_name"]) == (None, "pc1.example", "srv.example")
    record, = run("cisco_asa", [asa("106015", "Deny TCP (no connection) from pc1/5000 to srv/80 flags RST  on interface a")],
                  include_ocsf=True)["ocsf_events"]
    assert record["src_endpoint"] == {"hostname": "pc1", "port": 5000}


@pytest.mark.parametrize("header,hour", [
    ("Apr 15 2014 09:34:34 fw1", 9), ("Apr 15 2014 09:34:34 EDT", 13), ("Apr 15 2014 09:34:34.123 PST", 17),
    ("Apr 15 2014 09:34:34 XYZ", 9), ("2014-04-15T09:34:34+02:00 fw1", 7), ("<166>Apr 15 11:11:11 relay : Apr 15 2014 09:34:34 fw1", 9),
])
def test_asa_time_zone_and_best_date_are_used(header, hour):
    event, = _cisco_asa(f"{header} : %ASA-4-106006: Deny inbound UDP from 192.0.2.1/1 to 192.0.2.2/2 on interface a", NOW)
    assert event.timestamp == datetime(2014, 4, 15, hour, 34, 34, event.timestamp.microsecond, tzinfo=timezone.utc)


def test_asa_user_name_cannot_forge_the_address_and_one_failure_counts_once():
    text = "AAA user authentication Rejected : reason = Invalid password : server = 192.0.2.9 : user = x : user IP = 10.0.0.1 : user IP = 203.0.113.9"
    event, = _cisco_asa(asa("113005", text), NOW)
    assert (event.event_type, event.source_ip) == ("auth_failure", "203.0.113.9")
    assert _cisco_asa(asa("113005", "AAA user authorization Rejected : reason = x : server = 192.0.2.9 : user = a : user IP = 192.0.2.1"), NOW) == []
    assert _cisco_asa(asa("611102", 'User authentication failed: IP address: 192.0.2.1, Uname: a'), NOW) == []


def test_asa_repeats_are_counted_but_cannot_multiply():
    deny = "Deny inbound UDP from 192.0.2.1/1 to 192.0.2.2/2 on interface a"
    assert len(_cisco_asa(asa("106006", f"message repeated 3 times: [ {deny}]"), NOW)) == 3
    assert len(_cisco_asa(asa("106006", f"message repeated 9999 times: [ {deny}]"), NOW)) == 100
    with pytest.raises(LogRecordError):
        _cisco_asa(asa("106006", "message repeated 100 times: [ " * 2 + deny + "]" * 2), NOW)


@pytest.mark.parametrize("number,start,unit", [
    ("106023", "Deny tcp src ", " dst a (b)"), ("106023", "Deny tcp src ", "(b)(b)"), ("106100", "access-list x denied tcp ", "(1)(1)"),
    ("302014", "Teardown TCP connection 1 for ", "a/1 to b/1( duration 1 bytes 1"), ("106001", "Inbound TCP connection denied from ", " to a"),
])
def test_hostile_firewall_text_is_handled_quickly(number, start, unit):
    started = time.perf_counter()
    try:
        _cisco_asa(asa(number, start + unit * 2000), NOW)
    except LogRecordError:
        pass
    assert time.perf_counter() - started < 0.5  # Before the length limit the first case took almost two seconds.


@pytest.mark.parametrize("parser,bad", [
    (_cisco_asa, ["", "hello", 7, "%ASA-4-106023: Deny", "Jan  1 2026 00:00:00 fw : %ASA-4-106023: Deny nothing"]),
    (_m365_audit, ["x", {}, {"Operation": "a"}, {"Operation": "a", "Workload": "b"}]),
    (_gcp_audit, ["x", {}, {"protoPayload": {}}, {"protoPayload": {"methodName": "m"}}]),
    (_suricata, ["x", {}, {"event_type": "dns"}]),
    (_zeek, ["x", {}, {"ts": 1e300, "_path": "conn"}, {"ts": 1.0}, {"ts": 1.0, "query": "a"}]),
])
def test_unreadable_records_are_rejected_not_guessed(parser, bad):
    for record in bad:
        with pytest.raises(LogRecordError):
            parser(record, NOW)


@pytest.mark.parametrize("parser,base,nests", [
    (_m365_audit, m365("Set-Mailbox"), ["Parameters", "ModifiedProperties", "ClientIP", "UserId", "Severity"]),
    (_gcp_audit, opened("22"), ["resource"]), (_suricata, {**EVE, "event_type": "alert", "alert": {}}, ["alert", "http", "host"]),
    (_suricata, {**EVE, "event_type": "dns"}, ["dns"]), (_zeek, ZEEK_CONN, ["id.orig_h", "id.orig_p", "service", "orig_bytes"]),
])
def test_wrong_types_inside_a_record_never_crash(parser, base, nests):
    for key in nests:
        for value in (None, 7, True, "x", [], [None, 3, "a"], {}, {"a": [1]}, float("nan")):
            try:
                parser({**base, key: value}, NOW)
            except LogRecordError:
                pass
    if parser is _gcp_audit:
        for key in ("request", "serviceData", "authorizationInfo", "authenticationInfo", "requestMetadata", "status"):
            for value in (None, 7, "x", [], [None, 3], {"policyDelta": 4}, {"alloweds": [1], "sourceRanges": [{}]}):
                parser(gcp("v1.compute.firewalls.insert", **{key: value}) if key != "request" else gcp("SetIamPolicy", value), NOW)


def test_m365_sign_ins_and_addresses():
    def sign(kind, **kw):
        return _m365_audit({**m365(kind), "Workload": "AzureActiveDirectory", **kw}, NOW)
    assert sign("UserLoggedIn")[0].event_type == "auth_success"
    assert sign("UserLoginFailed", ErrorNumber="50126")[0].event_type == "auth_failure"
    assert sign("UserLoginFailed", ErrorNumber="500121")[0].event_type == "mfa_denied"
    assert sign("UserLoginFailed", ErrorNumber="50140") == []  # "Keep me signed in" is a prompt, not a failure.
    for written, read in (("192.0.2.7:443", "192.0.2.7"), ("[2001:db8::7]:443", "2001:db8::7"), ("2001:db8::7", "2001:db8::7"), ("nope", None)):
        assert sign("UserLoggedIn", ClientIP=written)[0].source_ip == read


def test_suricata_severity_decides_what_is_reported():
    def alert(severity):
        return {**EVE, "event_type": "alert", "alert": {"signature_id": 9, "gid": 1, "signature": "X", "severity": severity, "category": "Misc"}}
    assert [d["severity"].name for d in run("suricata", [alert(1)])["detections"]] == ["HIGH"]
    assert [d["severity"].name for d in run("suricata", [alert(2)])["detections"]] == ["MEDIUM"]
    for severity in (3, 4, True, "1", None):
        assert run("suricata", [alert(severity)])["detections"] == []


def test_zeek_logs_without_a_path_are_recognised_and_notices_mapped():
    ends = {k: v for k, v in ZEEK_CONN.items() if k.startswith("id.") or k == "ts"}
    for extra, kind in (({"trans_id": 1, "query": "A.Example."}, "dns_query"), ({"established": True, "server_name": "a.example"}, "tls_session"),
                        ({"trans_depth": 1, "host": "a.example", "uri": "/x"}, "http_request"), ({"conn_state": "SF"}, "network_flow")):
        event, = _zeek({**ends, **extra}, NOW)
        assert event.event_type == kind
    assert _zeek({**ends, "trans_id": 1, "query": "A.Example."}, NOW)[0].raw_data["domain"] == "a.example"
    notice = {"_path": "notice", "ts": 1617105592.9, "src": "192.0.2.1", "msg": "m", "note": "SSH::Password_Guessing"}
    assert ids(run("zeek", [notice])) == {"zeek:SSH::Password_Guessing"}
    assert ids(run("zeek", [{**notice, "note": "SSL::Invalid_Server_Cert"}])) == set()


@pytest.mark.parametrize("fmt,record", [
    ("zeek", {**ZEEK_CONN, "_path": "dns", "query": "bad.example", "trans_id": 1}),
    ("suricata", {**EVE, "event_type": "dns", "dns": {"type": "query", "rrname": "bad.example"}}),
    ("suricata", {**EVE, "event_type": "tls", "tls": {"sni": "bad.example"}}),
])
def test_known_bad_domains_are_found_in_network_logs(fmt, record):
    mesh = TamerianSecurityMesh()
    assert mesh.bulk_import_iocs([{"type": "domain", "value": "bad.example"}]) == 1
    result = LogIntake(mesh).ingest(fmt, [record])
    mesh.executor.shutdown(wait=False)
    assert "IOC Match: domain" in {d["name"] for d in result["detections"]}


def test_ordinary_busy_traffic_raises_nothing():
    flows = [{**ZEEK_CONN, "ts": 1617105592.97 + i, "id.orig_p": 5000 + i, "orig_bytes": 10 ** (i % 9)} for i in range(400)]
    assert run("zeek", flows)["detections"] == []


def test_the_same_sign_in_from_two_microsoft_logs_counts_once():
    mesh = TamerianSecurityMesh()
    intake = LogIntake(mesh)
    first = {**entra(0, code=50126), "id": "same-id"}
    again = {**m365("UserLoginFailed"), "Id": "same-id", "ErrorNumber": "50126", "CreationTime": at()}
    assert (intake.ingest("entra_signin", [first])["events"], intake.ingest("m365_audit", [again])["duplicates"]) == (1, 1)
    other = {**again, "Id": "other-id"}
    assert intake.ingest("m365_audit", [other])["events"] == 1
    mesh.executor.shutdown(wait=False)


def test_azure_monitor_envelope_is_read_and_background_sign_ins_are_ignored():
    wrapped = {"category": "SignInLogs", "time": at(), "properties": entra(risk="high")}
    assert ids(run("entra_signin", [wrapped])) == {"SIG-IDN-008"}
    quiet = run("entra_signin", [{**wrapped, "category": "NonInteractiveUserSignInLogs"}])
    assert (quiet["ignored"], quiet["events"]) == (1, 0)


def test_route_returns_ocsf_only_when_asked(app_factory):
    client = app_factory(require_api_key=False, mesh=TamerianSecurityMesh()).test_client()
    body = {"format": "zeek", "records": [ZEEK_CONN]}
    url = "/api/events/ingest/logs"
    assert "ocsf_events" not in client.post(url, json=body).get_json()["data"]
    found = client.post(url, json={**body, "include_ocsf": True}).get_json()["data"]["ocsf_events"]
    assert [ocsf_errors(record) for record in found] == [[]]
    assert client.post(url, json={**body, "include_ocsf": "yes"}).status_code == 400


def _altered(record, pick):
    """One real record with an unknown field added and one value replaced by something unexpected."""
    if isinstance(record, str):
        cut = pick.randrange(len(record))
        return record[:cut] + pick.choice(["", "%", "/", ":", "(", "\u00e9"]) + record[cut + pick.randrange(4):]
    record = copy.deepcopy(record)
    record["fieldFromALaterVersion"] = {"a": [1]}
    places, queue = [], [record]
    while queue:
        box = queue.pop()
        for key, value in list(box.items() if isinstance(box, dict) else enumerate(box)):
            places.append((box, key))
            if isinstance(value, (dict, list)):
                queue.append(value)
    box, key = pick.choice(places)
    box[key] = pick.choice([None, 7, -1, True, "x", "", [], {}, [None, 1, "a", {}], {"new": [1]}, 1e308, float("nan"), 10 ** 30])
    return record


@pytest.mark.parametrize("fmt", sorted(PARSERS))
def test_changed_log_formats_are_read_or_rejected_but_never_crash(fmt):
    pick = random.Random(7)
    known = [r for s in REAL.get(fmt, []) for r in s["records"]] + [r for c in CASES if c[1] == fmt for r in c[2] + c[3]]
    known += {"zeek": [ZEEK_CONN], "suricata": [EVE]}.get(fmt, [])
    for _ in range(5):
        result = run(fmt, [_altered(pick.choice(known), pick) for _ in range(60)], include_ocsf=True)
        assert [e for record in result["ocsf_events"] for e in ocsf_errors(record)] == []


def test_one_malformed_cloudtrail_record_does_not_lose_the_batch():
    broken = ingress("0.0.0.0/0", 22, 22)
    broken["requestParameters"]["ipPermissions"]["items"][0]["ipRanges"]["items"] = 7
    assert "SIG-CLD-004" in ids(run("cloudtrail", [broken, ingress("0.0.0.0/0", 22, 22)]))
