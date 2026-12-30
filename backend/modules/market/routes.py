"""QC OS — Market Intelligence Routes (clean: data sources only)"""
from __future__ import annotations
import requests
from flask import Blueprint, jsonify, request, current_app
from core.auth import require_api_permissions
from modules.market.engine import (
    get_market_snapshot, get_sources_status, fetch_fred, fetch_nasdaq,
)

market_bp = Blueprint("market", __name__)


@market_bp.get("/snapshot")
@require_api_permissions("read")
def snapshot():
    at = request.args.get("asset_type", "").strip().lower()
    sym = request.args.get("symbol", "").strip().upper()
    if not at or not sym:
        return jsonify({"error": "asset_type and symbol required"}), 400
    try:
        return jsonify(get_market_snapshot(current_app.config["settings"], at, sym))
    except ValueError:
        return jsonify({"error": "invalid_market_request"}), 400
    except requests.RequestException:
        return jsonify({"error": "market_provider_unavailable"}), 502


@market_bp.get("/fred/<series_id>")
@require_api_permissions("read")
def fred(series_id):
    try:
        return jsonify(fetch_fred(current_app.config["settings"], series_id))
    except ValueError:
        return jsonify({"error": "invalid_fred_request"}), 400
    except requests.RequestException:
        return jsonify({"error": "fred_provider_unavailable"}), 502


@market_bp.get("/nasdaq/<path:dataset>")
@require_api_permissions("read")
def nasdaq(dataset):
    limit = request.args.get("limit", 30, type=int)
    try:
        return jsonify(fetch_nasdaq(current_app.config["settings"], dataset, limit))
    except ValueError:
        return jsonify({"error": "invalid_nasdaq_request"}), 400
    except requests.HTTPError as e:
        # Upstream bodies and exception strings may contain request URLs with
        # provider API keys. Only the numeric status crosses the API boundary.
        return jsonify(
            {
                "error": "nasdaq_upstream_error",
                "upstream_status": e.response.status_code if e.response is not None else None,
            }
        ), 502
    except requests.RequestException:
        return jsonify({"error": "nasdaq_request_failed"}), 502


@market_bp.get("/sources")
@require_api_permissions("read")
def sources():
    return jsonify(get_sources_status(current_app.config["settings"]))
