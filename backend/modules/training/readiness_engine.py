"""
QC Advanced Training — readiness and capability catalog (no secrets in responses).
Used by external training harnesses / UIs to verify all Queen Califia surfaces before drills.
"""
from __future__ import annotations

import os
import math
import time
from typing import Any
from core.database import DatabaseBootReceipt


def _env_nonempty(name: str) -> bool:
    return bool((os.environ.get(name) or "").strip())


# Boot receipts are only recent startup evidence, never current DB health.
_DATABASE_BOOT_MAX_AGE_SECONDS = 300


def _database_boot_preflight(app) -> tuple[bool, str]:
    receipt = app.config.get("qc_database_boot_receipt")
    if _env_nonempty("QC_DATABASE_URL") or _env_nonempty("DATABASE_URL"):
        return False, "external database requires separate authorized validation"
    if not isinstance(receipt, DatabaseBootReceipt):
        return False, "database bootstrap evidence absent"
    if receipt.dialect != "sqlite" or receipt.required_schema_present is not True:
        return False, "SQLite bootstrap schema not confirmed"
    if not isinstance(receipt.monotonic_at, (int, float)) or isinstance(receipt.monotonic_at, bool):
        return False, "database bootstrap evidence invalid"
    age = time.monotonic() - receipt.monotonic_at
    if not math.isfinite(age) or not 0 <= age <= _DATABASE_BOOT_MAX_AGE_SECONDS:
        return False, "database bootstrap evidence expired or invalid; runtime not checked"
    return True, "recent SQLite bootstrap schema confirmed; current runtime not checked"


def build_capabilities_catalog() -> list[dict[str, Any]]:
    """Stable list of ability areas an advanced training module should exercise."""
    return [
        {
            "id": "cyber_chat",
            "name": "QC Console / conversation",
            "probe_hints": [
                "POST /api/chat/ with mode cyber|research|lab",
                "Verify actual engine and inference route metadata; configured provider is not proof of inference",
                "GET /api/training/specialists for bounded registered roles",
            ],
            "env_signals": ["QC_LLM_URL", "QC_LLM_API_KEY", "QC_LLM_MODEL"],
        },
        {
            "id": "vulnerability_engine",
            "name": "Vulnerability scan & remediation",
            "probe_hints": [
                "POST /api/vulns/scan with acknowledge_authorized + X-QC-API-Key",
                "GET /api/vulns/remediation",
                "Optional: Celery path requires QC_REDIS_URL + worker",
            ],
            "env_signals": ["QC_REDIS_URL", "QC_USE_CELERY", "QC_API_KEYS_FILE"],
        },
        {
            "id": "market_research",
            "name": "Research & Quant / market adapters",
            "probe_hints": [
                "GET /api/market/sources",
                "GET /api/market/snapshot or related market routes",
            ],
            "env_signals": ["FRED_API_KEY", "NASDAQ_API_KEY"],
        },
        {
            "id": "forecast_lab",
            "name": "Forecast lab",
            "probe_hints": ["POST /api/forecast/run", "GET /api/forecast/status (if exposed)"],
            "env_signals": [],
        },
        {
            "id": "identity_core",
            "name": "Identity Core / persona / learning",
            "probe_hints": [
                "GET /api/identity/state",
                "Admin routes may require X-QC-Admin-Key",
            ],
            "env_signals": ["QC_ADMIN_KEY"],
        },
        {
            "id": "telemetry_predictor",
            "name": "Telemetry & zero-day predictor (gateway)",
            "probe_hints": [
                "GET /api/v1/telemetry/summary",
                "GET /api/v1/predictor/status",
                "POST /api/v1/telemetry/advanced/process (when enabled)",
            ],
            "env_signals": [],
        },
        {
            "id": "mesh_incidents",
            "name": "Security mesh / incidents / IOCs",
            "probe_hints": [
                "GET /api/mesh/status",
                "GET /api/incidents",
                "GET /api/iocs",
            ],
            "env_signals": [],
        },
        {
            "id": "evolution_memory",
            "name": "Evolution engine & memory backups",
            "probe_hints": [
                "GET /api/v1/evolution/status",
                "Memory export routes may require X-QC-Memory-Token or admin",
            ],
            "env_signals": ["QC_EVOLUTION_DB", "QC_MEMORY_BACKUP_DIR", "QC_MEMORY_EXPORT_TOKEN"],
        },
        {
            "id": "threat_intel",
            "name": "Threat intelligence auto-sync",
            "probe_hints": ["Engine runs on schedule when QC_THREAT_INTEL_AUTO_SYNC=1"],
            "env_signals": ["QC_THREAT_INTEL_DB", "QC_THREAT_INTEL_AUTO_SYNC"],
        },
        {
            "id": "post_quantum_readiness",
            "name": "Post-quantum / TLS quantum readiness",
            "probe_hints": [
                "GET /api/v1/quantum/readiness (gateway; X-QC-API-Key; 503 until a qualified key vault is connected)",
                "Vuln scans expose quantum_readiness + quantum_risk_summary on results",
                "Optional: QC_ALLOW_SIMULATED_PQ=1 for demo without liboqs",
            ],
            "env_signals": [
                "QC_HYBRID_SIGNATURES",
                "QC_ALLOW_SIMULATED_PQ",
                "QC_PQ_VERIFY_HOOK",
                "QC_REQUIRE_HYBRID_SIGNATURES",
            ],
        },
    ]


def collect_route_hits(app) -> dict[str, bool]:
    """Which training-relevant routes exist on the mounted Flask app."""
    rules = {r.rule for r in app.url_map.iter_rules()}
    keys = {
        "api_chat": bool({"/api/chat", "/api/chat/"} & rules),
        "api_vulns_scan": "/api/vulns/scan" in rules,
        "api_market_sources": "/api/market/sources" in rules,
        "api_forecast": "/api/forecast/run" in rules,
        "api_identity_state": "/api/identity/state" in rules,
        "api_mesh_status": "/api/mesh/status" in rules,
        "api_incidents": "/api/incidents" in rules,
        "api_iocs": "/api/iocs" in rules,
        "api_telemetry_summary": "/api/v1/telemetry/summary" in rules,
        "api_predictor_status": "/api/v1/predictor/status" in rules,
        "api_evolution_status": "/api/v1/evolution/status" in rules,
        "api_quantum_readiness": "/api/v1/quantum/readiness" in rules,
        "healthz": "/healthz" in rules,
        "readyz": "/readyz" in rules,
    }
    return keys


def run_readiness_checks(app) -> dict[str, Any]:
    """
    Non-destructive checks. Does not call external LLM APIs (no extra cost).
    """
    checks: list[dict[str, Any]] = []
    mount_errors = app.config.get("qc_mount_debug", {}).get("errors", []) or []

    # Blueprint mount
    checks.append({
        "id": "dashboard_blueprints",
        "ok": len(mount_errors) == 0,
        "severity": "critical",
        "detail": "no mount errors" if not mount_errors else "see mount_errors",
        "mount_errors": mount_errors[:3] if mount_errors else [],
    })

    routes = collect_route_hits(app)
    checks.append({
        "id": "routes_conversation",
        "ok": routes.get("api_chat", False),
        "severity": "critical",
        "detail": "/api/chat mounted" if routes.get("api_chat") else "conversation blueprint missing",
        "routes": {"api_chat": routes.get("api_chat")},
    })
    checks.append({
        "id": "routes_vulnerability",
        "ok": routes.get("api_vulns_scan", False),
        "severity": "critical",
        "detail": "/api/vulns/scan present" if routes.get("api_vulns_scan") else "vuln route missing",
    })
    checks.append({
        "id": "routes_market_identity",
        "ok": routes.get("api_market_sources", False) and routes.get("api_identity_state", False),
        "severity": "high",
        "detail": "market + identity routes",
        "routes": {
            "market_sources": routes.get("api_market_sources"),
            "identity_state": routes.get("api_identity_state"),
        },
    })
    checks.append({
        "id": "routes_gateway_advanced",
        "ok": routes.get("api_telemetry_summary", False) and routes.get("api_predictor_status", False),
        "severity": "high",
        "detail": "telemetry + predictor on gateway",
        "routes": {
            "telemetry_summary": routes.get("api_telemetry_summary"),
            "predictor_status": routes.get("api_predictor_status"),
        },
    })
    checks.append({
        "id": "routes_evolution",
        "ok": routes.get("api_evolution_status", False),
        "severity": "high",
        "detail": "/api/v1/evolution/status present" if routes.get("api_evolution_status") else "evolution route missing",
    })
    # These routes are mounted but answer 503 until a qualified vault is connected,
    # so route presence alone is not a pass. Medium severity: the vault is held on
    # purpose and its absence does not invalidate the other preflight checks.
    quantum_route = routes.get("api_quantum_readiness", False)
    vault_qualified = app.config.get("qc_quantum_vault_qualified") is True
    checks.append({
        "id": "routes_quantum_readiness",
        "ok": quantum_route and vault_qualified,
        "severity": "medium",
        "detail": (
            "quantum readiness route missing on gateway" if not quantum_route else
            "quantum routes mounted and a qualified key vault is declared" if vault_qualified else
            "quantum routes mounted but held: no qualified key vault, so readiness, keygen and vault return 503"
        ),
        "routes": {"api_quantum_readiness": quantum_route},
        "vault_qualified": vault_qualified,
    })
    checks.append({
        "id": "routes_health",
        "ok": routes.get("healthz", False) and routes.get("readyz", False),
        "severity": "high",
        "detail": "healthz + readyz",
    })

    checks.append({
        "id": "routes_forecast_and_readonly_inventory",
        "ok": all(routes.get(k, False) for k in ("api_forecast","api_mesh_status","api_incidents","api_iocs")),
        "severity": "high",
        "detail": "forecast and inventory paths present; no operational methods invoked",
    })

    # Pure environment-fallback signal only: readiness intentionally performs
    # no request-time DB reads or model calls. An explicit admin selection can
    # use an approved loopback provider without an external API key.
    from ..conversation.engine import resolve_inference_route

    fallback = resolve_inference_route(current={"updated_at": None}).public()
    checks.append({
        "id": "llm_bridge_configured",
        "ok": fallback["configured"],
        "severity": "medium",
        "detail": (
            "Environment fallback route configured; selected provider and inference unverified"
            if fallback["configured"] else
            "No valid environment fallback route; explicit stored provider may still configure an approved local model"
        ),
        "environment_route": fallback,
        "hints": [
            "Inspect /api/identity/provider-status for requested and resolved provider",
            "Use an authenticated conversation result to verify actual inference",
            "Local providers do not require a remote API key",
        ],
    })

    # Only process-issued bootstrap metadata; no path handling on an HTTP request.
    db_ok, db_msg = _database_boot_preflight(app)
    checks.append({
        "id": "conversation_database",
        "ok": db_ok,
        "severity": "critical",
        "detail": db_msg,
        "evidence_scope": "recent bootstrap only; no current filesystem or database access",
    })

    # Async scans
    redis_ok = _env_nonempty("QC_REDIS_URL")
    checks.append({
        "id": "async_scan_queue",
        "ok": redis_ok,
        "severity": "high",
        "detail": "QC_REDIS_URL configured; queue health not checked" if redis_ok else "no Redis URL — async scans may 503 in production profile",
    })

    # Market live data
    fred = _env_nonempty("FRED_API_KEY")
    nasdaq = _env_nonempty("NASDAQ_API_KEY")
    checks.append({
        "id": "market_provider_keys",
        "ok": fred or nasdaq,
        "severity": "low",
        "detail": "FRED and/or Nasdaq configured" if (fred or nasdaq) else "macro/market drills may show degraded or placeholder data",
    })

    # Admin for identity admin routes
    admin = _env_nonempty("QC_ADMIN_KEY") or _env_nonempty("QC_API_KEYS_FILE")
    checks.append({
        "id": "admin_or_structured_keys",
        "ok": admin,
        "severity": "medium",
        "detail": "admin or keys.json path configured" if admin else "admin-gated training probes may 403",
    })

    # Training module opt-in
    training_on = os.environ.get("QC_ADVANCED_TRAINING", "").strip().lower() in ("1", "true", "yes", "on")
    checks.append({
        "id": "advanced_training_flag",
        "ok": True,
        "severity": "info",
        "detail": "QC_ADVANCED_TRAINING enabled in env" if training_on else "optional training scheduling flag; not certification",
        "qc_advanced_training": training_on,
    })

    critical_ok = all(c["ok"] for c in checks if c.get("severity") == "critical")
    high_ok = all(c["ok"] for c in checks if c.get("severity") == "high")

    return {
        "schema_version": 1,
        "ready_for_advanced_training": False,
        "preflight_checks_passed": bool(critical_ok and high_ok),
        "qualification_scope": "route/config/recent-bootstrap preflight only; capability behavior and production authorization not established",
        "ready_summary": {
            "critical_ok": critical_ok,
            "high_ok": high_ok,
        },
        "checks": checks,
        "capabilities_catalog": build_capabilities_catalog(),
        "training_module_notes": [
            "Call GET /api/training/readiness with X-QC-API-Key before batch drills.",
            "Do not expose Anthropic keys in browser UIs — proxy through this API or use qc_training_accelerator.py server-side.",
            "Bounded deterministic specialists and meta-intents may bypass the selected model; verify actual engine and fallback metadata.",
        ],
    }
