"""QC Advanced Training API — capability catalog and readiness (authenticated)."""
from __future__ import annotations

from flask import Blueprint, current_app, jsonify

from core.auth import require_api_permissions
from modules.training.readiness_engine import build_capabilities_catalog, run_readiness_checks

training_bp = Blueprint("training", __name__)


@training_bp.get("/capabilities-catalog")
def capabilities_catalog():
    """
    Public catalog of ability areas for training harnesses (no secrets, no auth).
    Safe to cache; use with GET /readiness for environment-specific status.
    """
    return jsonify(
        {
            "schema_version": 1,
            "name": "Queen Califia Advanced Training — capability catalog",
            "capabilities": build_capabilities_catalog(),
        },
    ), 200


@training_bp.get("/readiness")
@require_api_permissions("read")
def training_readiness():
    """
    Full subsystem checklist for advanced training modules.
    Requires the same API key as /api/chat/ (or QC_NO_AUTH=1 for dev).
    """
    payload = run_readiness_checks(current_app)
    # Always 200 so harnesses can parse JSON; use ready_for_advanced_training boolean.
    return jsonify(payload), 200

@training_bp.get("/specialists")
@require_api_permissions("read")
def specialist_status():
    """Static registered runtime roles, never a claim that an LLM is connected."""
    from modules.conversation.specialists import specialist_catalog

    roles = specialist_catalog()
    for role in roles:
        if role["id"] == "relation_deduction":
            role["runtime_status"] = "offline callable; no reviewed relation feed"
        elif role["available"]:
            role["runtime_status"] = "bounded handler"
        else:
            role["runtime_status"] = "not qualified / unavailable"
    return jsonify({
        "schema_version": 1,
        "specialists": roles,
        "learning_artifact_lifecycle": "offline contract; no artifact mounted in live inference",
        "qualification_scope": "Registered bounded handlers and explicit unavailable roles; no model or production qualification.",
    }), 200
