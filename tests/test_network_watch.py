"""Patterns across many connections: what must raise an alert, and what must not."""
from __future__ import annotations

import random
import time

import pytest

from core.tamerian_mesh import TamerianSecurityMesh
from engines import network_watch
from engines.log_intake import LogIntake
from engines.network_watch import NetworkWatch, base_domain
from tests.test_log_intake import at, asa, calls, conn, fetched, lookups, rpc, unproven, zeek

BEACON, TUNNEL, SCAN, SWEEP, SPREAD = (f"SIG-NET-{n:03d}" for n in range(10, 15))


def alerts(*batches, fmt="zeek"):
    mesh = TamerianSecurityMesh()
    intake = LogIntake(mesh)
    found = [d for records in batches for d in intake.ingest(fmt, records)["detections"]]
    mesh.executor.shutdown(wait=False)
    return found


def names(*batches, **kw):
    return {d["signature_id"] for d in alerts(*batches, **kw)}


def office(count=8):
    """Enough computers in view to tell a rare website from a popular one."""
    return [conn(0, src=f"10.0.0.{100 + i}", dst="203.0.113.1", port=8080) for i in range(count)]


def test_an_alert_says_who_did_what():
    found, = alerts(calls(60))
    assert found["description"] == "10.0.0.5 contacted 198.51.100.20 port 8443 about every 60 seconds, and almost no other computer uses it"


@pytest.mark.parametrize("gap", [60, 900])  # Every minute, and too slow for the calls-per-minute check.
def test_a_beacon_that_varies_its_timing_is_still_found(gap):
    chance = random.Random(7)
    when, records = 0.0, []
    for _ in range(60):
        when += gap * chance.uniform(0.7, 1.3)
        records.append(conn(when))
    assert BEACON in names(records)


def test_irregular_use_is_not_a_beacon():
    chance = random.Random(7)
    when, records = 0.0, []
    for _ in range(300):
        when += chance.expovariate(1 / 120)
        records.append(conn(when))
    assert names(records) == set()


def test_fast_calls_need_five_minutes():
    assert names(calls(2, count=100)) == set()
    assert BEACON in names(calls(2, count=200))


@pytest.mark.parametrize("change", [
    {"port": 123, "proto": "udp"}, {"port": 53}, {"state": "OTH"}, {"src": "203.0.113.5"}, {"dst": "224.0.0.5"}])
def test_regular_by_design_or_unusable_traffic_is_not_a_beacon(change):
    assert BEACON not in names(calls(60, **change))


def test_a_service_many_computers_use_is_not_a_beacon():
    records = [conn(i * 60 + n, src=f"10.0.0.{n}") for i in range(40) for n in (5, 6, 7)]
    assert names(records) == set()
    assert BEACON in names([r for r in records if r["id.orig_h"] != "10.0.0.7"])


def test_a_popular_website_with_many_addresses_is_not_a_beacon():
    def site(name):
        visits = [zeek("ssl", 1, src=f"10.0.0.{n}", dst=f"203.0.113.{n}", server_name=f"{n}.{name}") for n in range(20, 25)]
        return office() + visits + calls(60, service="ssl") + [zeek("ssl", 1, server_name=f"a.{name}")]
    assert names(site("example.com")) == set()
    assert BEACON in names(office() + calls(60, service="ssl") + [zeek("ssl", 1, server_name="a.example.com")])


def test_a_named_website_is_not_called_rare_on_a_tiny_network():
    assert names(calls(60, service="ssl") + [zeek("ssl", 1, server_name="a.example.com")]) == set()


@pytest.mark.parametrize("name", ["", "198.51.100.20"])
def test_a_secure_site_without_a_name_can_be_a_beacon(name):
    assert BEACON in names(calls(60, service="ssl") + [zeek("ssl", 1, server_name=name)])


def test_a_visit_without_a_name_does_not_erase_a_known_name():
    assert names(calls(60, service="ssl,http") + [zeek("ssl", 1, server_name="a.example.com"), zeek("ssl", 2)]) == set()


def test_a_website_whose_name_no_log_shows_is_not_judged():
    assert names(office() + calls(60, service="ssl")) == set()
    assert names(office() + calls(60, port=443)) == set()
    assert BEACON in names(office() + calls(60, port=443, state="REJ"))


def through_proxy(host, gap=60, src="10.0.0.5", count=40):
    return [r for i in range(count) for r in (
        conn(i * gap, src=src, dst="10.0.0.2", port=3128),
        zeek("http", i * gap + 0.1, src=src, dst="10.0.0.2", port=3128, method="CONNECT", host=host, uri=host))]


def test_behind_a_proxy_the_website_is_judged_and_not_the_proxy():
    found, = alerts(office() + through_proxy("c2.example.com:443"))
    assert found["description"].startswith("10.0.0.5 contacted c2.example.com through a web proxy about every 60 seconds")
    assert names(office() + [r for n in (5, 6, 7) for r in through_proxy("c2.example.com:443", src=f"10.0.0.{n}")]) == set()
    assert names(through_proxy("c2.example.com:443")) == set(), "two computers cannot show that a website is rare"
    assert "contacted 198.51.100.7 through a web proxy" in alerts(through_proxy("198.51.100.7:443"))[0]["description"]


def test_file_sharing_details_are_not_counted_as_new_connections():
    details = [zeek("dce_rpc", i * 60, dst="10.0.0.9", port=445, proto="tcp", endpoint="samr", operation="x") for i in range(60)]
    assert names(details) == set()


def test_one_pattern_is_reported_once_a_day_even_across_batches():
    day = calls(60, count=3000)
    found = alerts(*[day[i:i + 500] for i in range(0, 3000, 500)])
    assert [d["signature_id"] for d in found] == [BEACON, BEACON]
    assert found[0]["event_time"][:10] != found[1]["event_time"][:10]


def test_hash_lookups_by_security_products_are_not_a_tunnel():
    for domain in ("avqs.mcafee.com", "zen.spamhaus.org", "1.2.in-addr.arpa", "host.local"):
        assert names(lookups("6dde0175375169c68f{:04d}." + domain)) == set()


def test_long_names_asked_again_and_again_are_not_a_tunnel():
    names_used = [f"6dde0175375169c68f{i:04d}.cdn.example.com" for i in range(120)]
    records = [zeek("dns", i / 2, port=53, query=names_used[i % 60 if i < 600 else i % 120], qtype_name="A") for i in range(1100)]
    assert names(records) == set()


def test_a_tunnel_hidden_among_other_lookups_is_found():
    assert TUNNEL in names(lookups("6dde0175375169c68f{:04d}.t.example.co.uk") + lookups("www.example.com", 300))
    assert names([r for i in range(150) for r in lookups(f"a-long-service-name-{i}.example{i}.com", 1)]) == set()


@pytest.mark.parametrize("name,expected", [
    ("a.b.example.com", "example.com"), ("a.example.co.uk.", "example.co.uk"), ("Example.COM", "example.com"),
    ("co.uk", "co.uk"), ("x.t.co", "t.co"), ("", ""), ("localhost", "localhost")])
def test_registered_domain(name, expected):
    assert base_domain(name) == expected


def test_scans_from_the_internet_are_not_reported():
    assert names([conn(i, "REJ", src="203.0.113.5", dst="10.0.0.9", port=1000 + i) for i in range(60)]) == set()


def test_zeek_marks_public_addresses_that_belong_to_the_organization():
    scan = [conn(i, "REJ", src="203.0.113.5", dst="203.0.113.9", port=1000 + i, local_orig=True, local_resp=True) for i in range(25)]
    assert names(scan) == {SCAN}
    assert SPREAD in names([conn(i, src="203.0.113.5", dst=f"203.0.113.{i + 20}", port=445, local_orig=True, local_resp=True) for i in range(12)])


def test_websites_all_failing_at_once_need_more_targets_than_an_internal_sweep():
    def failed(count):
        return [conn(i, "S0", dst=f"198.51.100.{i}", port=443) for i in range(1, count)]
    assert names(failed(40)) == set()
    assert SWEEP in names(failed(60))
    assert SWEEP in names([conn(i, "S0", dst=f"10.0.1.{i}", port=443) for i in range(1, 25)])


def eve(seconds, port, state="new", **extra):
    return {"timestamp": at(seconds + 30), "event_type": "flow", "src_ip": "10.0.0.5", "src_port": 50000, "dest_ip": "10.0.0.9",
            "dest_port": port, "proto": "TCP", "flow": {"start": at(seconds), "state": state, "pkts_toclient": 1}, **extra}


def test_suricata_and_cisco_logs_show_the_same_patterns():
    assert SCAN in names([eve(i, 1000 + i) for i in range(25)], fmt="suricata")
    assert SCAN in names([eve(i, 1000 + i, "closed", tcp={"rst": True}) for i in range(25)], fmt="suricata")
    assert names([eve(i, 1000 + i, "closed") for i in range(25)], fmt="suricata") == set()
    assert BEACON in names([eve(i * 60, 9000, "closed") for i in range(40)], fmt="suricata")
    ends = [0, 290, 20, 250, 60, 200, 10, 280]  # A flow is logged when it ends, but what counts is when it started.
    late = [{**eve(i * 300, 9000, "closed"), "timestamp": at(i * 300 + ends[i % 8])} for i in range(40)]
    assert BEACON in names(late, fmt="suricata")
    deny = "Deny tcp src inside:10.0.0.5/50000 dst outside:198.51.100.9/{} by access-group \"a\" [0x0, 0x0]"
    assert SCAN in names([asa("106023", deny.format(1000 + i), i) for i in range(25)], fmt="cisco_asa")
    stray = "Deny TCP (no connection) from 10.0.0.5/443 to 198.51.100.9/{} flags ACK on interface inside"
    assert names([asa("106015", stray.format(1000 + i), i) for i in range(25)], fmt="cisco_asa") == set()
    built = "{} outbound TCP connection {} for outside:198.51.100.9/9000 (198.51.100.9/9000) to inside:10.0.0.5/50000 (10.0.0.5/50000){}"
    assert BEACON in names([asa("302013", built.format("Built", i, ""), i * 60) for i in range(40)], fmt="cisco_asa")
    ended = [asa("302014", built.format("Teardown", i, " duration 0:00:01 bytes 10"), i * 60) for i in range(40)]
    assert names(ended, fmt="cisco_asa") == set()


def test_remote_actions_name_the_computers_and_repeats_are_counted():
    mesh = TamerianSecurityMesh()
    result = LogIntake(mesh).ingest("zeek", [rpc("svcctl", "CreateServiceW")] * 5)
    mesh.executor.shutdown(wait=False)
    assert [(d["signature_id"], d["source_ip"]) for d in result["detections"]] == [("SIG-NET-015", "10.0.0.5")]
    assert result["repeat_detections_suppressed"] == 4


def test_newer_web_protocols_are_named_and_judged():
    def quic(**named):
        return calls(60, port=443, proto="udp", service="quic") + [zeek("quic", 1, port=443, **named)]
    assert BEACON in names(office() + quic())
    assert BEACON in names(office() + quic(server_name="a.example.com"))
    assert names(quic(server_name="a.example.com")) == set()
    flows = [{**eve(i * 60, 443, "established"), "proto": "UDP", "app_proto": "quic"} for i in range(40)]
    hello = {**eve(0, 443), "event_type": "quic", "proto": "UDP", "quic": {"sni": "a.example.com"}}
    assert names(flows + [hello], fmt="suricata") == set()


@pytest.mark.parametrize("flood", [
    lambda i: conn(i / 300, "REJ", dst="10.0.0.9", port=1000 + i),
    lambda i: conn(i / 300, "S0", dst=f"10.1.{i // 250}.{i % 250 + 1}", port=3389),
    lambda i: conn(i / 300, dst=f"10.1.{i // 250}.{i % 250 + 1}", port=445)], ids=["ports", "hosts", "shares"])
def test_one_noisy_source_does_not_grow_the_tables(flood):
    mesh = TamerianSecurityMesh()
    intake = LogIntake(mesh)
    for start in range(0, 3000, 1000):
        intake.ingest("zeek", [flood(i) for i in range(start, start + 1000)])
    mesh.executor.shutdown(wait=False)
    watch = intake._network
    assert max(len(entry) for table in (watch._ports, watch._hosts, watch._shares) for entry in table.values()) <= 50


def test_memory_stays_bounded_and_a_flood_stays_fast(monkeypatch):
    monkeypatch.setattr(network_watch, "MAX_TRACKED", 200)
    monkeypatch.setattr(network_watch, "MAX_DETAILED", 200)
    mesh = TamerianSecurityMesh()
    intake = LogIntake(mesh)
    started = time.monotonic()
    for part in range(5):
        intake.ingest("zeek", [conn(i, "S0", src=f"10.{part}.{i // 250}.{i % 250 + 1}", dst=f"10.9.{i // 250}.{i % 250 + 1}", port=i + 1000)
                               for i in range(1000)])
    intake.ingest("zeek", calls(0.5, count=1000))
    mesh.executor.shutdown(wait=False)
    assert time.monotonic() - started < 30
    watch: NetworkWatch = intake._network
    for table in (watch._calls, watch._minutes, watch._users, watch._names, watch._proxies, watch._dns, watch._ports, watch._hosts, watch._shares, watch._told):
        assert len(table) <= 200


PROGRAM, FOLLOW_UP, UNPROVEN = "SIG-NET-018", "SIG-NET-019", "SIG-NET-020"


def test_a_program_from_an_address_many_computers_use_is_ordinary():
    others = [conn(0, src=f"10.0.0.{i}", port=80) for i in range(20, 23)]
    assert PROGRAM in names([*others[:1], fetched(5)])
    assert PROGRAM not in names([*others, fetched(5)])


def test_an_address_that_has_shown_a_name_is_not_bare():
    named = zeek("ssl", 0, port=443, server_name="cdn.example.com")
    assert names([named, fetched(5)] + [unproven(10 + i) for i in range(20)]) == set()


@pytest.mark.parametrize("fields,found", [
    ({"resp_mime_types": None, "uri": "/tools/a.exe?x=1"}, True), ({"resp_mime_types": None, "uri": "/a.exe", "status_code": 404}, False),
    ({"resp_mime_types": ["application/x-msdownload"]}, True), ({"resp_mime_types": ["text/plain"], "uri": "/a.exe.txt"}, False),
])
def test_what_counts_as_a_program(fields, found):
    assert (PROGRAM in names([fetched(**fields)])) is found


def test_a_program_by_address_through_a_proxy_names_the_address():
    found, = alerts([fetched(dst="10.0.0.2", port=3128, uri="http://198.51.100.9/a", host="198.51.100.9")])
    assert found["signature_id"] == PROGRAM and "from 198.51.100.9 through a web proxy" in found["description"]


@pytest.mark.parametrize("subject,issuer,found", [("CN=a", "CN=a", True), ("CN=a", "CN=b", False), ("CN=a", None, False)])
def test_a_certificate_signed_by_itself(subject, issuer, found):
    records = [zeek("ssl", i, subject=subject, issuer=issuer) for i in range(10)]
    assert (UNPROVEN in names(records)) is found
    eve = [{"timestamp": at(i), "event_type": "tls", "src_ip": "10.0.0.5", "src_port": 5, "dest_ip": "198.51.100.20", "dest_port": 443,
            "proto": "TCP", "tls": {"subject": subject, "issuerdn": issuer}} for i in range(10)]
    assert (UNPROVEN in names(eve, fmt="suricata")) is found


def test_suricata_shows_a_program_and_the_session_after_it():
    common = {"src_ip": "10.0.0.5", "src_port": 5, "dest_ip": "198.51.100.20", "proto": "TCP"}
    web = {"timestamp": at(), "event_type": "http", "dest_port": 80, **common,
           "http": {"url": "/a", "http_method": "GET", "status": 200, "http_content_type": "application/x-msdownload"}}
    flow = {"timestamp": at(200), "event_type": "flow", "dest_port": 4444, **common,
            "flow": {"start": at(60), "age": 120, "state": "closed", "pkts_toclient": 9}}
    assert names([web, flow], fmt="suricata") == {PROGRAM, FOLLOW_UP}
    flow["flow"]["age"] = 5
    assert names([web, flow], fmt="suricata") == {PROGRAM}
