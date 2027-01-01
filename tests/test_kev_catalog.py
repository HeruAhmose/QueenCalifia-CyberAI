"""CISA KEV loading, NVD range matching and scanner integration (offline, loopback only)."""
from __future__ import annotations

import json
import re
import socket
import threading

import pytest

from engines.kev_catalog import SNAPSHOT_PATH, VERSION_RULES, KevCatalogError, load_catalog, parse_catalog
from engines.live_scanner import LiveScanner, ServiceInfo
from engines.vulnerability_engine import VulnerabilityEngine


@pytest.fixture(scope="module")
def catalog():
    loaded = load_catalog(str(SNAPSHOT_PATH))
    assert loaded.loaded, loaded.error
    return loaded


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.delenv("QC_KEV_CATALOG_FILE", raising=False)
    built = VulnerabilityEngine({"db_path": str(tmp_path / "q.db"), "target_allowlist": "127.0.0.0/8"})
    yield built
    built.executor.shutdown(wait=True)


def _http(*headers, body=""):
    return "\r\n".join(("HTTP/1.1 200 OK",) + headers) + "\r\n\r\n" + body


def _ids(matches):
    return {m.rule.cve_id for m in matches}


def _document(**changes):
    entry = {"cveID": "CVE-2021-41773", "vendorProject": "Apache", "product": "HTTP Server",
             "vulnerabilityName": "fixture", "dateAdded": "2021-11-03"}
    doc = {"catalogVersion": "1", "dateReleased": "2026-01-01T00:00:00Z", "count": 1, "vulnerabilities": [entry]}
    doc.update(changes)
    return json.dumps(doc).encode()


# ── Catalog integrity ─────────────────────────────────────────────────────────

def test_snapshot_is_the_real_catalog(catalog):
    assert len(catalog.entries) > 1500
    assert catalog.entries["CVE-2021-44228"]["product"] == "Log4j2"
    assert "CVE-2023-44228" not in catalog.entries


def test_every_rule_and_curated_flag_agrees_with_kev(catalog, engine):
    assert {r.cve_id for r in VERSION_RULES} <= set(catalog.entries)
    for cve_id, entry in engine.cve_database.items():
        assert re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id), cve_id
        assert entry["cisa_kev"] is (cve_id in catalog.entries), cve_id
    assert "Log4Shell" in engine.cve_database["CVE-2021-44228"]["title"]
    assert len(engine.cve_database) == 6


@pytest.mark.parametrize("raw", [
    b"", b"[]", b"\xff", b"{}", _document(count=2), _document(count=True), _document(count=0, vulnerabilities=[]),
    _document(dateReleased="yesterday"), _document(dateReleased="2026-01-01"), _document(catalogVersion=""),
    _document(vulnerabilities=[{"cveID": "CVE-2021-41773"}]),
    _document(vulnerabilities=["CVE-2021-41773"]),
    _document(count=2, vulnerabilities=json.loads(_document())["vulnerabilities"] * 2),
])
def test_malformed_catalogs_are_rejected(raw):
    with pytest.raises(KevCatalogError):
        parse_catalog(raw)


def test_unusable_configured_catalog_never_falls_back(tmp_path, monkeypatch):
    bad = tmp_path / "kev.json"
    bad.write_text("{}")
    monkeypatch.setenv("QC_KEV_CATALOG_FILE", str(bad))
    held = load_catalog()
    assert not held.loaded and held.error and held.is_known_exploited("CVE-2021-44228") is None
    assert held.match_banner(_http("Server: Apache/2.4.49")) == []
    monkeypatch.setenv("QC_KEV_CATALOG_FILE", str(tmp_path / "missing.json"))
    assert load_catalog().status()["loaded"] is False


# ── Version matching: both sides of every published boundary ──────────────────

@pytest.mark.parametrize("server,present,absent", [
    ("Apache/2.4.49 (Unix)", {"CVE-2021-41773", "CVE-2021-42013", "CVE-2024-38475"}, {"CVE-2019-0211"}),
    ("Apache/2.4.50", {"CVE-2021-42013"}, {"CVE-2021-41773"}),
    ("Apache/2.4.38", {"CVE-2019-0211"}, {"CVE-2021-41773"}),
    ("Apache/2.4.16", {"CVE-2024-38475"}, {"CVE-2019-0211"}),
    ("Apache/2.4.59", {"CVE-2024-38474", "CVE-2024-38475"}, {"CVE-2021-42013"}),
    ("Microsoft-IIS/6.0", {"CVE-2017-7269"}, set()),
])
def test_http_server_ranges(catalog, server, present, absent):
    found = _ids(catalog.match_banner(_http(f"Server: {server}")))
    assert present <= found and not (absent & found)


@pytest.mark.parametrize("banner", [
    _http("Server: Apache/2.4.60"), _http("Server: Apache/2.4.7.1x-custom"), _http("Server: Apache"),
    _http("Server: Apache-Coyote/1.1"), _http("Server: nginx/1.18.0"), _http("Server: Microsoft-IIS/10.0"),
    _http("Server: nginx", body="Server: Apache/2.4.49"), _http("X-Note: Server: Apache/2.4.49"),
    _http("X-Jenkins: 2.442"), _http("X-Jenkins: 2.426.3"), "SSH-2.0-OpenSSH_9.6p1", "", None,
    "220 mail.example ESMTP Exim 4.93", "220 mail.example ESMTP Exim 4.92-RC4",
    "220 ProFTPD 1.3.5a Server", "220 ProFTPD 1.3.6 Server", "220 we migrated from Exim 4.91",
])
def test_no_finding_without_an_affected_advertised_version(catalog, banner):
    assert catalog.match_banner(banner) == []


@pytest.mark.parametrize("banner,expected", [
    (_http("Server: Jetty(10)", "X-Jenkins: 2.441"), {"CVE-2024-23897"}),
    (_http("X-Jenkins: 2.426.2"), {"CVE-2024-23897"}),
    (_http("X-Jenkins: 2.46.1"), {"CVE-2024-23897", "CVE-2017-1000353"}),
    (_http("X-Jenkins: 2.46.2"), {"CVE-2024-23897"}),
    ("220 mail.example ESMTP Exim 4.91 Thu, 31 Dec", {"CVE-2019-10149"}),
    ("220 mail.example ESMTP Exim 4.90_1 Thu", {"CVE-2019-10149"}),
    ("220 mail.example ESMTP Exim 4.90 Thu", {"CVE-2019-10149", "CVE-2018-6789"}),
    ("220 mail.example ESMTP Exim 4.92.2 Thu", {"CVE-2019-16928"}),
    ("220 ProFTPD 1.3.5 Server (Debian)", {"CVE-2015-3306"}),
    (_http(body=json.dumps({"version": {"number": "1.4.2"}, "tagline": "You Know, for Search"})), {"CVE-2015-1427"}),
    (_http(body=json.dumps({"version": {"number": "1.3.8"}, "tagline": "You Know, for Search"})), set()),
])
def test_other_products(catalog, banner, expected):
    assert _ids(catalog.match_banner(banner)) == expected


# ── Real scanner path against an owned loopback service ───────────────────────

@pytest.fixture
def banner_server():
    servers = []

    def start(payload, greet=False):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        servers.append(listener)
        requests = []

        def serve():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(2)
                    try:
                        if not greet:
                            data = conn.recv(4096)
                            if not data:
                                continue
                            requests.append(data)
                        conn.sendall(payload.encode())
                    except OSError:
                        pass
        threading.Thread(target=serve, daemon=True).start()
        return listener.getsockname()[1], requests

    yield start
    for listener in servers:
        listener.close()


def _scan(engine, port):
    return engine.scan_target("127.0.0.1", scan_type="quick", port_range=(port, port))


def test_scan_reports_kev_match_end_to_end(engine, banner_server):
    port, requests = banner_server(_http("X-Jenkins: 2.441"))
    scan = _scan(engine, port)
    row = next(f for f in scan.findings if f.get("cve_id") == "CVE-2024-23897")
    assert row["known_exploited"] is True and row["severity"] == "CRITICAL" and row["cvss_score"] == 9.8
    assert "2.441" in row["description"] and "exploitation was not attempted" in row["description"]
    assert row["remediation"] == engine.cve_database["CVE-2024-23897"]["remediation"]
    assert requests == [b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"]
    plan = engine.generate_remediation_plan()
    assert plan["priority_actions"][0]["cve_id"] == "CVE-2024-23897"


def test_scan_of_fixed_or_hidden_version_reports_no_cve(engine, banner_server):
    fixed, _ = banner_server(_http("Server: Apache/2.4.60"))
    hidden, _ = banner_server(_http("Server: Apache"))
    assert not [f for f in _scan(engine, fixed).findings if f.get("cve_id")]
    scan = _scan(engine, hidden)
    assert not [f for f in scan.findings if f.get("cve_id")]
    assert any("applicability was not determined" in note for note in scan.notes)


def test_unavailable_catalog_is_disclosed_by_scan_and_status(tmp_path, banner_server):
    engine = VulnerabilityEngine({"db_path": str(tmp_path / "q.db"), "target_allowlist": "127.0.0.0/8",
                                  "kev_catalog_file": str(tmp_path / "absent.json")})
    port, _ = banner_server(_http("Server: Apache/2.4.49"))
    scan = _scan(engine, port)
    assert not [f for f in scan.findings if f.get("cve_id")]
    assert any("KEV matching unavailable" in note for note in scan.notes)
    assert engine.get_status()["kev_catalog"]["loaded"] is False
    engine.executor.shutdown(wait=True)


def test_silent_service_does_not_fail_the_scan(engine):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        scan = _scan(engine, listener.getsockname()[1])
    assert scan.assets_discovered == 1 and not [f for f in scan.findings if f.get("cve_id")]


def test_live_scanner_uses_the_same_catalog(tmp_path):
    scanner = LiveScanner({"db_path": str(tmp_path / "s.db")})
    svc = ServiceInfo(port=80)
    svc.service, svc.version, svc.banner = "http", "Apache/2.4.49", _http("Server: Apache/2.4.49")
    ids = [f.cve_id for f in scanner._correlate_cves("127.0.0.1", 80, svc)]
    assert {"CVE-2021-41773", "CVE-2021-42013"} <= set(ids)
    assert len(ids) == len(set(ids))


def test_status_reports_rule_counts_not_framework_claims(engine):
    status = engine.get_status()
    assert status["compliance_rule_counts"] == {"CIS Benchmarks": 6, "NIST SP 800-53": 5}
    assert status["cve_database_size"] == 6
    assert status["kev_catalog"]["entries"] > status["kev_catalog"]["version_matchable_cves"] > 0
