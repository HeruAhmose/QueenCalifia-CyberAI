"""Strict contained API profile; no optional capability authorization."""
from __future__ import annotations

import os
import runpy
from pathlib import Path

from core.runtime_marker import AUTHORIZED, authorization_marker_status
from core.restricted_database_authority import restricted_authority

MARKER_PATH = "/var/lib/queen-califia/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED"

REQUIRED = {
    "QC_PRODUCTION": "1",
    "QC_SERVICE_ROLE": "api",
    "QC_EDGE_API_ONLY": "1",
    "QC_EDGE_RUNTIME_GATE": "1",
    "QC_USE_CELERY": "0",
    "QC_ALLOW_LOCAL_SCAN_FALLBACK": "0",
    "QC_REQUIRE_REDIS": "1",
    "QC_AUTONOMY_ENABLED": "0",
    "QC_AUTO_LEARNING_ENABLED": "0",
    "QC_DENY_PUBLIC_TARGETS": "1",
    "QC_SCAN_ALLOWLIST": "",
}
SAFE_DEFAULTS = {
    "QC_NO_AUTH": "0",
    "QC_ALLOW_INSECURE_BOOTSTRAP": "0",
    "QC_ALLOW_INSECURE_SECRETS": "0",
}


def edge_api_only_profile() -> bool:
    """Return True only for the complete exact edge profile and fixed marker.

    No partial or malformed edge flags fall back to ordinary product startup.
    Ordinary non-edge callers retain their original production constraints.
    The marker proves only the transport startup condition, never capability
    qualification. Entry point still separately enforces provider and TLS.
    """
    profile = os.environ.get("QC_EDGE_API_ONLY", "0")
    gate = os.environ.get("QC_EDGE_RUNTIME_GATE", "0")
    if profile not in {"0", "1"} or gate not in {"0", "1"}:
        raise RuntimeError("invalid contained backend profile flag")
    if profile == "0" and gate == "0":
        # Once a restricted connection authority is bound, flags must never
        # downgrade this process to the ordinary startup path.
        restricted_authority()
        return False
    for name, expected in REQUIRED.items():
        if os.environ.get(name) != expected:
            raise RuntimeError(f"contained backend profile requires {name}={expected}")
    for name, expected in SAFE_DEFAULTS.items():
        if os.environ.get(name, expected) != expected:
            raise RuntimeError(f"contained backend profile requires {name}={expected}")
    if os.environ.get("QC_EDGE_RUNTIME_GATE_FILE", MARKER_PATH) != MARKER_PATH:
        raise RuntimeError("contained backend marker path mismatch")
    if authorization_marker_status(MARKER_PATH) != AUTHORIZED:
        raise RuntimeError("contained backend runtime marker held")
    # Verify the same full provider, pooler, and fixed certificate contract
    # enforced by the container entrypoint, including for direct WSGI use.
    validator = Path(__file__).resolve().parents[1] / "scripts/edge/validate-runtime-env.py"
    try:
        runpy.run_path(str(validator))["main"]()
    except (SystemExit, OSError, KeyError, ValueError) as exc:
        raise RuntimeError("contained backend transport environment invalid") from exc
    return True
