"""Contain legacy shared-memory routes until tenant binding is available."""
from __future__ import annotations

import os


def production() -> bool:
    return os.environ.get("QC_PRODUCTION", "0") == "1"


def operator_learning_enabled() -> bool:
    # This is a deployment mode, not an identity or tenant-isolation claim.
    return not production() or os.environ.get("QC_SINGLE_OPERATOR_LEARNING", "0") == "1"


def protect_private_learning_routes():
    """Production uses an owner-only, explicit deployment mode or refuses access."""
    if not production():
        return None
    from flask import jsonify, request
    from core.auth import require_admin

    if request.method == "OPTIONS" and getattr(request.url_rule, "provide_automatic_options", False):
        return None
    if not operator_learning_enabled():
        return jsonify({"error": "private_learning_unavailable"}), 503

    @require_admin
    def authorize_owner():
        # A Flask before_request hook continues only on a None return.
        return None

    return authorize_owner()
