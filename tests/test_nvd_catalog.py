"""NVD version matching: range semantics, product identification and scanner wiring (offline)."""
from __future__ import annotations

import json
import re

import pytest

from engines.live_scanner import HostResult, LiveScanner, ServiceInfo
from engines.nvd_catalog import (PRODUCTS, SNAPSHOT_PATH, NvdCatalog, NvdCatalogError, _affected, identify,
                                 load_snapshot, parse_snapshot, version_key)
from engines.vulnerability_engine import VulnerabilityEngine
from scripts.update_nvd_snapshot import _ranges, _score
from test_kev_catalog import _http, _scan, banner_server  # noqa: F401


@pytest.fixture(scope="module")
def catalog():
    loaded = load_snapshot()
    assert loaded.error == ""
    return loaded


def span(start=None, start_incl=True, end=None, end_incl=False, version="*", update="*"):
    return [version, update, "*", start, start_incl, end, end_incl, []]


@pytest.mark.parametrize("version,entry,expected", [
    ("2.4.9", span(end="2.4.10"), True), ("2.4.10", span(end="2.4.10"), False), ("2.4.10", span(end="2.4.10", end_incl=True), True),
    ("2.4.0", span(start="2.4", end="2.5"), True), ("2.4.0", span(start="2.4.0", start_incl=False, end="2.5"), False),
    ("2.3.9", span(start="2.4", end="2.5"), False),
    # Letters after an OpenSSL version are later releases.
    ("1.0.2k", span(start="1.0.2", end="1.0.2l"), True), ("1.0.2l", span(start="1.0.2", end="1.0.2l"), False),
    # OpenSSH patch levels are listed separately from range ends.
    ("9.3p1", span(end="9.3"), False), ("9.3p1", span(version="9.3", update="p1"), True), ("9.3p2", span(version="9.3", update="p1"), False),
    ("9.2p1", span(end="9.3"), True), ("9.3p1", span(end="9.3", end_incl=True), True), ("9.3p1", span(end="9.3p2"), True),
    # Prereleases come before the release they lead to.
    ("10.0.0-M5", span(version="10.0.0", update="milestone5"), False), ("2.4.1-rc1", span(end="2.4.1"), True),
    ("4.2", span(version="4.2"), True), ("4.2", span(version="4.2", update="beta1"), False), ("4.2", span(version="-"), False),
    # Listed for every version: no evidence about this one.
    ("4.2", span(), False),
    ("1.1.1k", span(version="1.1.1"), False), ("9.6p1", span(version="9.6"), True), ("0.9.8zc", span(end="0.9.8ze"), True),
    ("9.0.0.M1", span(version="9.0.0", update="milestone1"), False), ("1.1.0", span(version="1.1.0", update="-"), True),
])
def test_range_semantics(version, entry, expected):
    assert _affected(version_key(version), entry) is expected


@pytest.mark.parametrize("text", ["", "unknown", "2.x", "1.2.3.foo.4", None])
def test_uncomparable_version_has_no_key(text):
    assert version_key(text) is None


@pytest.mark.parametrize("banner,expected", [
    (_http("Server: Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3"), {"apache_httpd": "2.4.49", "openssl": "1.1.1k", "php": "7.4.3"}),
    (_http("Server: nginx/1.18.0 (Ubuntu)\r\nX-Powered-By: PHP/8.1.2"), {"nginx": "1.18.0", "php": "8.1.2"}),
    ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n", {"openssh": "9.6p1"}),
    ("SSH-2.0-OpenSSH_for_Windows_8.1\r\n", {"openssh": "8.1"}),
    ("J\x00\x00\x00\n8.0.32-0ubuntu0.22.04.2\x00rest", {"mysql": "8.0.32"}),
    ("Y\x00\x00\x00\n5.5.5-10.6.12-MariaDB-0ubuntu0\x00rest", {"mariadb": "10.6.12"}),
    ("220 mail.example.test ESMTP Exim 4.94.2 Tue\r\n", {"exim": "4.94.2"}),
    ("220 (vsFTPd 3.0.3)\r\n", {"vsftpd": "3.0.3"}),
    ("$99\r\n# Server\r\nredis_version:6.0.9\r\nredis_mode:standalone", {"redis": "6.0.9"}),
    (_http("Server: Jetty(9.4.43.v20210629)"), {"jetty": "9.4.43"}),
    # Mentions are not identification, and hidden versions stay unknown.
    (_http("Server: nginx") + "We moved from Apache/2.4.49 and PHP/5.4.0", {}),
    (_http("X-Note: Server: Apache/2.4.49"), {}), ("220 mx ESMTP Postfix\r\n", {}), ("", {}), (None, {}),
])
def test_identify(banner, expected):
    assert dict(identify(banner)) == expected


def test_snapshot_is_complete_and_scored(catalog):
    assert set(catalog.products) == set(PRODUCTS)
    rows = [c for group in catalog.products.values() for c in group]
    assert catalog.cve_count > 2000
    assert sum(c["epss"] is not None for c in rows) / len(rows) > 0.95
    assert "not endorsed or certified by the NVD" in json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))["notice"]


@pytest.mark.parametrize("product,version,present,absent", [
    ("openssh", "8.9p1", {"CVE-2024-6387", "CVE-2023-38408"}, {"CVE-2006-5051"}),
    ("openssh", "9.8p1", set(), {"CVE-2024-6387", "CVE-2023-38408"}),
    ("openssh", "7.4p1", {"CVE-2023-38408"}, {"CVE-2024-6387"}),
    ("apache_httpd", "2.4.49", {"CVE-2021-41773", "CVE-2023-25690"}, set()),
    ("apache_httpd", "2.4.56", set(), {"CVE-2021-41773", "CVE-2023-25690"}),
    ("openssl", "1.0.1f", {"CVE-2014-0160"}, set()),
    ("openssl", "1.0.1g", set(), {"CVE-2014-0160"}),
    ("openssl", "1.1.1k", {"CVE-2021-3711"}, {"CVE-2018-0734"}),
])
def test_known_cves(catalog, product, version, present, absent):
    ids = {m.cve_id for m in catalog.match_version(product, version)}
    assert present <= ids and not absent & ids


def test_distribution_package_warning(catalog):
    plain = catalog.match_banner("SSH-2.0-OpenSSH_8.9p1\r\n")
    packaged = catalog.match_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
    assert [m.cve_id for m in plain] == [m.cve_id for m in packaged]
    assert all("Ubuntu package" in m.description for m in packaged) and not any("package, which" in m.description for m in plain)


def test_jenkins_release_lines_are_not_mixed():
    row = {"id": "CVE-2024-0001", "cvss": 9.8, "vector": "", "text": "", "disputed": False, "epss": None,
           "ranges": [["*", "*", "lts", None, True, "2.426.3", False, []], ["*", "*", "-", None, True, "2.442", False, []]]}
    fake = NvdCatalog({"jenkins": [row]}, "2027-01-01T00:00:00Z")
    assert fake.match_version("jenkins", "2.426.2") and not fake.match_version("jenkins", "2.426.3")
    assert fake.match_version("jenkins", "2.441") and not fake.match_version("jenkins", "2.442")


def test_importer_keeps_bounds_and_platform_conditions():
    def match(criteria, vulnerable=True, **bounds):
        return {"vulnerable": vulnerable, "criteria": f"cpe:2.3:{criteria}", **bounds}
    cve = {"configurations": [
        {"operator": "AND", "nodes": [
            {"operator": "OR", "cpeMatch": [match("a:x:y:*:*:*:*:*:*:*:*", versionStartExcluding="1.0", versionEndIncluding="2.0"),
                                            match("a:other:z:*:*:*:*:*:*:*:*")]},
            {"operator": "OR", "cpeMatch": [match("o:microsoft:windows:-:*:*:*:*:*:*:*", vulnerable=False)]}]},
        {"negate": True, "nodes": [{"cpeMatch": [match("a:x:y:9:*:*:*:*:*:*:*")]}]},
    ]}
    assert _ranges(cve, {"x:y"}) == [["*", "*", "*", "1.0", False, "2.0", True, ["microsoft windows"]]]
    assert _score({"cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 5.0, "vectorString": "old"}}],
                   "cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 7.0, "vectorString": "b"}},
                                     {"type": "Primary", "cvssData": {"baseScore": 9.0, "vectorString": "a"}}]}) == (9.0, "a")
    assert _score({}) == (None, "")


def test_damaged_snapshot_is_refused_and_disclosed(tmp_path, banner_server):  # noqa: F811
    good = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    for change in ({"cves": 1}, {"products": {}}, {"retrieved": "yesterday"}):
        with pytest.raises(NvdCatalogError):
            parse_snapshot(json.dumps({**good, **change}).encode())
    engine = VulnerabilityEngine({"db_path": str(tmp_path / "q.db"), "target_allowlist": "127.0.0.0/8",
                                  "nvd_snapshot_file": str(tmp_path / "absent.json")})
    port, _ = banner_server(_http("Server: nginx/1.18.0"))
    scan = _scan(engine, port)
    assert any("NVD matching unavailable" in note for note in scan.notes)
    assert engine.get_status()["nvd_catalog"]["loaded"] is False
    old = tmp_path / "old.json"
    old.write_text(json.dumps({**good, "retrieved": "2020-01-01T00:00:00Z"}), encoding="utf-8")
    engine.nvd_catalog = load_snapshot(str(old))
    assert any("newer CVEs are not matched" in note for note in _scan(engine, port).notes)
    engine.executor.shutdown(wait=True)


def test_scan_end_to_end(tmp_path, banner_server):  # noqa: F811
    engine = VulnerabilityEngine({"db_path": str(tmp_path / "q.db"), "target_allowlist": "127.0.0.0/8"})
    port, _ = banner_server(_http("Server: Apache/2.4.49 (Unix)"))
    rows = [f for f in _scan(engine, port).findings if f.get("cve_id")]
    ids = [r["cve_id"] for r in rows]
    assert len(ids) == len(set(ids)) and {"CVE-2021-41773", "CVE-2023-25690"} <= set(ids)
    row = next(r for r in rows if r["cve_id"] == "CVE-2023-25690")
    assert 0 < row["epss_score"] <= 1 and row["cvss_score"] == 9.8 and "exploitation was not attempted" in row["description"]
    hidden, _ = banner_server(_http("Server: Caddy"))
    scan = _scan(engine, hidden)
    assert any("do not mean the service is unaffected" in note for note in scan.notes)
    engine.executor.shutdown(wait=True)


def test_live_scanner_has_no_guessed_cves(tmp_path):
    scanner = LiveScanner({"db_path": str(tmp_path / "s.db")})
    for version, banner in (("Postfix", "220 mx ESMTP Postfix"), ("SSH-2.0-OpenSSH_9.8p1", "SSH-2.0-OpenSSH_9.8p1"),
                            ("MongoDB 5.0", "")):
        ids = {f.cve_id for f in scanner._correlate_cves("127.0.0.1", 1, ServiceInfo(port=1, version=version, banner=banner))}
        assert not ids & {"CVE-2023-51764", "CVE-2024-6387", "CVE-2024-1351"}
    source = re.sub(r"#.*", "", open(LiveScanner.__init__.__globals__["__file__"], encoding="utf-8").read())
    assert not re.search(r"CVE-\d{4}-\d+", source)


def test_known_exploited_findings_keep_their_epss_score(tmp_path, banner_server):  # noqa: F811
    engine = VulnerabilityEngine({"db_path": str(tmp_path / "q.db"), "target_allowlist": "127.0.0.0/8"})
    port, _ = banner_server(_http("Server: Apache/2.4.49 (Unix)"))
    rows = {f["cve_id"]: f for f in _scan(engine, port).findings if f.get("cve_id")}
    assert engine.kev_catalog.match_banner(_http("Server: Apache/2.4.49 (Unix)"))
    assert rows["CVE-2021-41773"]["known_exploited"] is True and rows["CVE-2021-41773"]["epss_score"] > 0.5
    engine.executor.shutdown(wait=True)


def _live(tmp_path, **config):
    return LiveScanner({"db_path": str(tmp_path / "s.db"), "scan_allowlist": "127.0.0.0/8", **config})


def test_live_scanner_reports_exploitation_evidence(tmp_path):
    scanner = _live(tmp_path)

    def text(banner, cve_id):
        found = scanner._correlate_cves("127.0.0.1", 1, ServiceInfo(port=1, banner=banner))
        return next(f.description for f in found if f.cve_id == cve_id)

    from_kev_rule = text(_http("Server: Apache/2.4.49 (Unix)"), "CVE-2021-41773")
    assert "CISA lists" in from_kev_rule and "EPSS estimates" in from_kev_rule
    # In CISA's catalog, but matched only through NVD's range.
    only_nvd = text(_http("X-Powered-By: PHP/7.2.0"), "CVE-2019-11043")
    assert only_nvd.count("CISA lists") == 1 and "EPSS estimates" in only_nvd
    assert "CISA lists" not in text(_http("Server: Apache/2.4.49 (Unix)"), "CVE-2023-25690")


def test_live_scanner_says_what_it_could_not_determine(tmp_path):
    # A real scan that reports these notes is in test_live_scanner.py.
    host = HostResult(ip="127.0.0.1", services={port: ServiceInfo(port=port, banner=banner) for port, banner in (
        (80, _http("Server: Caddy")), (81, _http("Server: lighttpd/1.4.53")), (82, ""))})
    notes = _live(tmp_path)._scope_notes([host])
    assert len(notes) == 1 and "127.0.0.1:80 " in notes[0] and "do not mean" in notes[0]
    missing = _live(tmp_path, nvd_snapshot_file=str(tmp_path / "absent.json"))
    assert any("NVD matching unavailable" in note for note in missing._scope_notes([]))
