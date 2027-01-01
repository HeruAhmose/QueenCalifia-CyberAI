"""Pytest fixtures for QueenCalifia CyberAI."""

from __future__ import annotations

import uuid
import json
import os
import sys

# Validate fixture authority before importing any QC product package.
# This is a test-run precondition, not production/runtime authorization.
from urllib.parse import urlsplit


def _validate_test_services(env):
    for key in ("QC_DATABASE_URL", "DATABASE_URL", "QC_CELERY_BROKER_URL",
                "QC_CELERY_RESULT_BACKEND"):
        if env.get(key, "").strip():
            raise RuntimeError("pytest refuses inherited runtime service configuration: " + key)

    def split_fixture(raw, kind):
        try:
            value = urlsplit(raw)
            if value.hostname not in ("127.0.0.1", "::1") or value.port is None:
                raise ValueError()
            if value.query or value.fragment:
                raise ValueError()
            if kind == "postgres":
                if value.scheme not in ("postgresql", "postgres") or value.path != "/queen_ci" or value.username != "queen":
                    raise ValueError()
            else:
                if value.scheme not in ("redis", "rediss") or value.path not in tuple("/" + str(n) for n in range(1, 16)):
                    raise ValueError()
        except (ValueError, TypeError):
            raise RuntimeError("pytest requires a named, explicitly isolated loopback " + kind + " fixture") from None
        return value

    test_pg = env.get("QC_TEST_POSTGRES_URL", "").strip()
    if test_pg:
        split_fixture(test_pg, "postgres")
    test_redis = env.get("QC_TEST_REDIS_URL", "").strip()
    runtime_redis = env.get("QC_REDIS_URL", "").strip()
    if runtime_redis and runtime_redis != test_redis:
        raise RuntimeError("pytest refuses inherited Redis; set the explicit isolated QC_TEST_REDIS_URL fixture")
    if test_redis:
        split_fixture(test_redis, "redis")
        env["QC_REDIS_URL"] = test_redis
    else:
        env.pop("QC_REDIS_URL", None)


_validate_test_services(os.environ)


# Ensure repo root is importable under all pytest import modes
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from core.api_key_crypto import (
    API_KEY_HASH_SCHEME,
    API_KEY_STORE_VERSION,
    api_key_fingerprint,
)
from dataclasses import dataclass
from typing import Any, Dict

import pytest

from api.gateway import SecurityConfig, create_security_api


def pytest_ignore_collect(collection_path, config):  # type: ignore[no-untyped-def]
    """
    Skip test modules that depend on optional packages not present in this repo.

    The sovereignty test suite references a `sovereignty` package that is not
    currently checked into this repository. Ignoring those modules keeps the
    rest of the production validation signal actionable until that package is
    restored or split into its own distribution.
    """
    filename = collection_path.name
    if filename.startswith("test_sovereignty") or filename == "test_v35_purple_quantum.py":
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        sovereignty_root = os.path.join(repo_root, "sovereignty")
        if not os.path.isdir(sovereignty_root):
            return True
    return False


class DummyMesh:
    def get_mesh_status(self) -> Dict[str, Any]:
        return {"status": "ok"}

    def get_active_threats(self) -> Dict[str, Any]:
        return {"threats": []}

    def ingest_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        return {"accepted": True}

    def get_iocs(self) -> Dict[str, Any]:
        return {"iocs": []}

    def add_ioc(self, ioc: Dict[str, Any]) -> Dict[str, Any]:
        return {"added": True, "ioc": ioc}

    def add_iocs(self, iocs: list[Dict[str, Any]]) -> Dict[str, Any]:
        return {"added": len(iocs)}


class DummyVuln:
    def scan_target(self, target: str, scan_type: str = "full"):
        class _Scan:
            scan_id = "local-scan-1"

            def to_dict(self):
                return {"scan_id": self.scan_id, "target": target, "scan_type": scan_type}

        return _Scan()

    def submit_scan(self, target: str, scan_type: str = "full") -> Dict[str, Any]:
        return {"scan_id": "job-1", "status": "queued", "target": target, "scan_type": scan_type}

    def get_scan_job(self, scan_id: str):
        return {"scan_id": scan_id, "status": "queued"}

    def get_status(self):
        return {"status": "ok"}

    def get_remediation_templates(self):
        return {"templates": []}

    def scan_webapp(self, url: str):
        return {"url": url, "findings": []}

    def scan_web_application(self, url: str):
        return self.scan_webapp(url)

    def scan_target(self, target: str, scan_type: str = "full"):
        return {"target": target, "scan_type": scan_type, "findings": [], "risk_score": 0}

    def generate_remediation_plan(self, asset_id: str = ""):
        return {"asset_id": asset_id, "actions": []}


class DummyLiveScanner:
    """In-memory live-scanner test double for gateway-isolation fixtures."""

    def scan(self, target: str, scan_type: str = "full", ports=None):
        class _Report:
            def to_dict(self):
                return {
                    "scan_id": "live-test-1",
                    "target": target,
                    "scan_type": scan_type,
                    "ports": ports,
                    "findings": [],
                }

        return _Report()

    def get_scan(self, scan_id: str):
        return None

    def get_all_findings(self, severity=None, status: str = "open"):
        return []

    def get_baselines(self):
        return []

    def get_status(self):
        return {
            "engine": "DummyLiveScanner",
            "storage_backend": "memory-test-double",
            "scans_completed": 0,
            "total_findings": 0,
        }


class DummyIncident:
    def __init__(self, incident_id: str, title: str, description: str):
        self.incident_id = incident_id
        self.title = title
        self.description = description

    def to_dict(self):
        return {"incident_id": self.incident_id, "title": self.title, "description": self.description}


class DummyIR:
    def __init__(self):
        self._evidence = {}
        self._incidents = {}

    def list_incidents(self):
        return []

    def create_incident(
        self,
        *,
        title: str,
        description: str,
        severity=None,
        category=None,
        source_events=None,
        attack_chain_id=None,
        affected_assets=None,
        indicators=None,
        mitre_techniques=None,
        auto_respond: bool = True,
    ):
        incident_id = "inc-1"
        inc = DummyIncident(incident_id, title, description)
        self._incidents[incident_id] = inc
        return inc

    def get_incident_report(self, incident_id: str):
        inc = self._incidents.get(incident_id)
        if not inc:
            return None
        return {"incident_id": incident_id, "title": inc.title, "description": inc.description, "actions": []}

    def approve_action(self, incident_id: str, action_id: str, approver: str):
        return True

    def deny_action(self, incident_id: str, action_id: str, approver: str, reason: str):
        return True

    def rollback_action(self, incident_id: str, action_id: str, actor: str, reason: str):
        return True

    def list_evidence(self, incident_id: str):
        return list(self._evidence.get(incident_id, []))

    def add_evidence(
        self,
        *,
        incident_id: str,
        evidence_type: str,
        source: str,
        storage_location: str,
        hash_sha256: str,
        size_bytes: int = 0,
        notes: str = "",
        collector: str = "test",
    ):
        ev_id = f"ev-{uuid.uuid4().hex[:6]}"
        ev = {
            "evidence_id": ev_id,
            "evidence_type": evidence_type,
            "source": source,
            "storage_location": storage_location,
            "hash_sha256": hash_sha256,
            "size_bytes": int(size_bytes or 0),
            "notes": notes,
            "collector": collector,
            "tombstoned": False,
            "chain_of_custody": [{"timestamp": "now", "actor": collector, "action": "ADDED", "details": ""}],
        }
        self._evidence.setdefault(incident_id, []).append(ev)
        return ev

    def get_evidence(self, incident_id: str, evidence_id: str):
        for ev in self._evidence.get(incident_id, []):
            if ev["evidence_id"] == evidence_id:
                return ev
        raise KeyError("evidence not found")

    def tombstone_evidence(self, *, incident_id: str, evidence_id: str, actor: str, reason: str = ""):
        ev = self.get_evidence(incident_id, evidence_id)
        ev["tombstoned"] = True
        ev["tombstoned_by"] = actor
        ev["tombstone_reason"] = reason
        return ev

    def get_status(self):
        return {"status": "ok"}


def _make_keys_json(api_key: str, pepper: str) -> str:
    key_hash = api_key_fingerprint(api_key, pepper)
    data = {
        "version": API_KEY_STORE_VERSION,
        "hash_scheme": API_KEY_HASH_SCHEME,
        "keys": [
            {
                "key_hash": key_hash,
                "role": "admin",
                "permissions": ["read", "write", "execute", "admin"],
                "rate_limit": 240,
                "created_at": "2026-02-05T00:00:00Z",
                "description": "test key",
                "revoked": False,
            }
        ],
    }
    return json.dumps(data)


@pytest.fixture()
def app_factory(tmp_path, monkeypatch):
    def _make(require_api_key: bool = True, production: bool = False, mesh=None):
        monkeypatch.setenv("QC_PRODUCTION", "1" if production else "0")
        monkeypatch.setenv("QC_LOG_FORMAT", "plain")
        monkeypatch.setenv("QC_AUDIT_LOG_FILE", str(tmp_path / "audit.jsonl"))
        monkeypatch.setenv("QC_API_KEY_PEPPER", "pepper-test")
        monkeypatch.setenv("QC_AUDIT_HMAC_KEY", "hmac-test")
        if "QC_REDIS_URL" not in os.environ:
            monkeypatch.delenv("QC_REDIS_URL", raising=False)
        if "QC_BUDGET_ENABLED" not in os.environ:
            monkeypatch.setenv("QC_BUDGET_ENABLED", "0")

        if require_api_key:
            monkeypatch.setenv("QC_API_KEYS_JSON", _make_keys_json("test-api-key", "pepper-test"))
        else:
            monkeypatch.delenv("QC_API_KEYS_JSON", raising=False)

        # The gateway accepts an explicitly supplied inert scanner; it no
        # longer constructs one at startup. Preserve the existing in-memory
        # fixture surface without touching the externalized factory.
        cfg = SecurityConfig(require_api_key=require_api_key, rate_limit_requests_per_minute=120)
        app = create_security_api(
            mesh or DummyMesh(), DummyVuln(), DummyIR(), config=cfg,
            live_scanner=DummyLiveScanner(),
        )
        app.testing = True
        return app

    return _make

@pytest.fixture(autouse=True)
def redis_namespace_each_test(monkeypatch):
    """Unique namespace per test; no database-wide cleanup or connection."""
    if os.environ.get("QC_TEST_REDIS_URL", "").strip():
        monkeypatch.setenv("QC_REDIS_PREFIX", f"qc:test:{uuid.uuid4().hex}:")
        from core.redis_client import get_redis
        get_redis.cache_clear()
        try:
            yield
        finally:
            get_redis.cache_clear()
    else:
        yield
