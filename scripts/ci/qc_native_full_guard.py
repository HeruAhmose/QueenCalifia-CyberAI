"""Extend the isolated pytest guard to authorize real scanner calls only in its owned fixture."""
import os
import pytest
import qc_native_pytest_guard as base
def pytest_configure(config):
    base.pytest_configure(config)
    from engines.live_scanner import LiveScanner
    run=LiveScanner.scan
    def scoped_scan(self,target,scan_type="full",ports=None):
        if os.environ.get("QC_NATIVE_SCOPE") != "scanner" or target != "127.0.0.1" or not ports or not set(ports).issubset(base.SCANNER_PORTS):
            base.deny("scanner-call-outside-owned-fixture")
        return run(self,target,scan_type=scan_type,ports=ports)
    LiveScanner.scan=scoped_scan
@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    original=os.environ.get("QC_NATIVE_SCOPE","full")
    base.SCANNER_PORTS=set()
    if item.path.name=="test_live_scanner.py":
        os.environ["QC_NATIVE_SCOPE"]="scanner"
        fixtures=getattr(item,"funcargs",{})
        if fixtures.get("http_server") is not None:base.SCANNER_PORTS.add(fixtures["http_server"].server_port)
        if fixtures.get("closed_port") is not None:base.SCANNER_PORTS.add(fixtures["closed_port"])
    try:yield
    finally:
        os.environ["QC_NATIVE_SCOPE"]=original
        base.SCANNER_PORTS=set()
def pytest_sessionfinish(session,exitstatus):base.pytest_sessionfinish(session,exitstatus)
