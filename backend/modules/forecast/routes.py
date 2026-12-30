"""QC OS — Forecast, Portfolio & Quant Routes (complete)"""
from __future__ import annotations
from flask import Blueprint, jsonify, request, current_app
from core.auth import require_api_permissions, require_admin
from modules.forecast.engine import (
    create_forecast_run, create_paper_portfolio, list_paper_portfolios, compute_risk_budget,
)
from modules.market.engine import analyze_portfolio, run_quant_optimizer

forecast_bp = Blueprint("forecast", __name__)


@forecast_bp.post("/run")
@require_api_permissions("read", "write")
def run_forecast():
    """Dispatch to regime_detection, telemetry_forecast, scenario, signal_ensemble, risk_budget."""
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_research_request"}), 400
    user_id = str(payload.get("user_id", "anonymous"))
    run_type = str(payload.get("run_type", ""))
    input_data = payload.get("input", {})

    valid = ["regime_detection", "telemetry_forecast", "scenario", "signal_ensemble", "risk_budget"]
    if run_type not in valid:
        return jsonify({"error": f"run_type must be one of: {valid}"}), 400

    settings = current_app.config["settings"]
    try:
        result = create_forecast_run(settings.db_path, user_id, run_type, input_data)
    except ValueError:
        return jsonify({"error": "invalid_forecast_input"}), 400
    return jsonify(result)


@forecast_bp.post("/portfolio/create")
@require_api_permissions("write")
def create_portfolio():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_research_request"}), 400
    user_id = str(payload.get("user_id", "anonymous"))
    name = str(payload.get("name", "Untitled"))
    holdings = payload.get("holdings", {})
    if not holdings or not isinstance(holdings, dict):
        return jsonify({"error": "holdings must be a non-empty dict {asset: value}"}), 400
    settings = current_app.config["settings"]
    try:
        return jsonify(create_paper_portfolio(settings.db_path, user_id, name, holdings))
    except ValueError:
        return jsonify({"error": "invalid_paper_holdings"}), 400


@forecast_bp.get("/portfolio/list")
@require_api_permissions("read")
def list_portfolios():
    user_id = request.args.get("user_id", "anonymous")
    settings = current_app.config["settings"]
    return jsonify({"portfolios": list_paper_portfolios(settings.db_path, user_id)})


@forecast_bp.post("/portfolio/risk")
@require_api_permissions("read")
def risk_budget():
    """Simple risk budget: {holdings: {asset: value}, max_drawdown: 0.15}"""
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_research_request"}), 400
    holdings = payload.get("holdings", {})
    if not holdings:
        return jsonify({"error": "holdings required"}), 400
    try:
        return jsonify(compute_risk_budget(holdings, payload.get("max_drawdown", 0.15)))
    except ValueError:
        return jsonify({"error": "invalid_risk_budget"}), 400


@forecast_bp.post("/portfolio/analyze")
@require_api_permissions("read")
def portfolio_analyze():
    """Detailed analysis: [{symbol, asset_type, units, latest_price, cost_basis}]"""
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_research_request"}), 400
    holdings = payload.get("holdings")
    if not isinstance(holdings, list) or not holdings:
        return jsonify({"error": "holdings must be a non-empty array"}), 400
    settings = current_app.config["settings"]
    try:
        return jsonify(analyze_portfolio(settings, holdings))
    except ValueError:
        return jsonify({"error": "invalid_or_unpriced_holdings"}), 400


@forecast_bp.post("/quant/run")
@require_admin
def quant_run():
    """Admin-only: guarded research optimizer."""
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_research_request"}), 400
    settings = current_app.config["settings"]
    try:
        result = run_quant_optimizer(settings, payload)
    except ValueError:
        return jsonify({"error": "invalid_quant_research_input"}), 400
    from core.database import audit
    audit(settings.db_path, "quant_run", "admin", None, {
        "engine_mode": result.get("engine_mode"), "quantum_ready": result.get("quantum_ready")})
    return jsonify(result)


@forecast_bp.post("/admin/promote-signal")
@require_admin
def promote_signal():
    """Admin-only: promote a completed forecast run's signals."""
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_research_request"}), 400
    run_id = payload.get("run_id", "")
    if not run_id:
        return jsonify({"error": "run_id required"}), 400

    from core.database import get_db, audit
    settings = current_app.config["settings"]

    with get_db(settings.db_path) as conn:
        run = conn.execute(
            "SELECT * FROM forecast_runs WHERE id = ? AND status = 'completed'", (run_id,)
        ).fetchone()
        if not run:
            return jsonify({"error": "run not found or not completed"}), 404
        conn.execute("UPDATE forecast_runs SET promoted = 1, status = 'reviewed' WHERE id = ?", (run_id,))

    audit(settings.db_path, "signal_promote", "admin", run_id, {"run_type": run["run_type"]})
    return jsonify({"promoted": True, "run_id": run_id, "note": "Research review receipt only; not authorization to trade."})
