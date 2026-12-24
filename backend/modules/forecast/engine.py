"""Read-only forecast and portfolio research heuristics, not verified predictions.

The outputs describe supplied or locally ingested observations. They do not
establish calibrated confidence, out-of-sample performance, or authorization
to trade. Daily annualization requires explicit or verified daily sampling.
"""
from __future__ import annotations

import json
import math
import uuid
from statistics import mean, pstdev
from .validation import holdings_values, number, price

from core.database import get_db, get_market_history, utc_now, audit


# ═══════════════════════════════════════════════════════════════
#  REGIME DETECTION (combined: vol regimes + trend + momentum + mean)
# ═══════════════════════════════════════════════════════════════

def detect_regime(prices: list[float], window: int = 20, sampling: str = "unspecified") -> dict:
    """Descriptive regime and trend calculations; annualize only daily observations."""
    if not isinstance(prices, list) or len(prices) > 10000:
        raise ValueError("prices must be a bounded list")
    if isinstance(window, bool) or not isinstance(window, int) or not 2 <= window <= 500:
        raise ValueError("window must be an integer from 2 to 500")
    if sampling not in ("unspecified", "daily"):
        raise ValueError("sampling must be unspecified or daily")
    prices = [number(p, "price", minimum=1e-12) for p in prices]
    if len(prices) < window + 1:
        return {"regime": "insufficient_data", "confidence": 0.0,
                "confidence_kind": "heuristic_not_probability", "note": f"Need at least {window + 1} price points."}
    returns = [(prices[i] - prices[i - 1]) / prices[i - 1] for i in range(1, len(prices))]
    if not all(math.isfinite(r) for r in returns):
        raise ValueError("return arithmetic outside supported range")
    recent_returns = returns[-window:]
    recent_vol = pstdev(recent_returns)
    annualized = recent_vol * math.sqrt(252) if sampling == "daily" else None
    if annualized is None:
        regime = "unqualified_sampling"
    elif annualized < 0.10:
        regime = "low_volatility"
    elif annualized < 0.20:
        regime = "normal"
    elif annualized < 0.35:
        regime = "high_volatility"
    else:
        regime = "crisis"
    short_n = min(5, window)
    sma_short = sum(prices[-short_n:]) / short_n
    sma_long = sum(prices[-window:]) / window
    trend = "bullish" if sma_short > sma_long else "bearish" if sma_short < sma_long else "neutral"
    momentum = (prices[-1] - prices[0]) / prices[0]
    if not math.isfinite(momentum):
        raise ValueError("momentum arithmetic outside supported range")
    mean_return = mean(returns)
    return_vol = pstdev(returns) if len(returns) > 1 else 0.0
    confidence = min(0.7 + len(prices) / 500, 0.92)
    return {"regime": regime, "trend": trend,
            "annualized_vol": round(annualized, 4) if annualized is not None else None,
            "recent_observation_return_vol": round(recent_vol, 6),
            "return_vol": round(return_vol, 6), "momentum": round(momentum, 6),
            "mean_return": round(mean_return, 6), "sma_short": round(sma_short, 2),
            "sma_long": round(sma_long, 2), "data_points": len(prices), "window": window,
            "sampling": sampling, "annualization_basis": "252_DAILY_OBSERVATIONS" if annualized is not None else None,
            "confidence": round(confidence, 4), "confidence_kind": "heuristic_not_probability",
            "note": "Observed-series descriptive arithmetic only. Daily sampling must be established to annualize; no forecast accuracy or trading signal."}


# ═══════════════════════════════════════════════════════════════
#  TELEMETRY FORECAST (from stored market snapshots + regime)
# ═══════════════════════════════════════════════════════════════

def forecast_from_history(db_path, asset_type: str, symbol: str, horizon: str = "observations_only", *, as_of: str | None = None) -> dict:
    """Describe observations available at an explicit cutoff; no future horizon is implemented."""
    if not isinstance(asset_type, str) or not asset_type.strip() or not isinstance(symbol, str) or not symbol.strip():
        raise ValueError("asset_type and symbol are required")
    if horizon not in ("observations_only", "short"):
        raise ValueError("future forecast horizons are not implemented")
    cutoff = as_of if as_of is not None else utc_now()
    history = get_market_history(db_path, asset_type, symbol, limit=50, as_of=cutoff)
    base = {"asset_type": asset_type, "symbol": symbol, "horizon": "observations_only",
            "as_of": cutoff, "future_horizon": None, "prediction_validated": False,
            "classification_only": True, "confidence_kind": "heuristic_not_probability"}
    prices = []
    try:
        prices = [price(h.get("price")) for h in history]
    except ValueError:
        return {**base, "signal": "observe", "confidence": 0.0, "history_points": len(history),
                "mode": "telemetry_unqualified", "rationale": "Invalid or missing stored observations; no classification."}
    if len(prices) < 3:
        return {**base, "signal": "observe", "confidence": 0.0,
                "rationale": "Not enough validated local observations. No forecast.",
                "history_points": len(prices), "mode": "telemetry_stub"}
    # Spacing here is ingestion time, not necessarily an exchange event timestamp.
    # Even daily ingestion does not prove daily market close sampling.
    # Avoid annualizing market telemetry without verified event-frequency provenance.
    sampling = "unspecified"
    window = min(20, max(2, len(prices) - 1))
    regime = detect_regime(prices, window=window, sampling=sampling)
    momentum = regime.get("momentum", 0.0); vol = regime.get("return_vol", 0.0)
    regime_state = regime.get("regime", "unknown")
    if regime_state == "crisis":
        signal = "risk_off"
    elif momentum > 0.015 and vol < 0.03:
        signal = "bullish_watch"
    elif momentum < -0.015 and vol < 0.03:
        signal = "bearish_watch"
    elif regime_state == "low_volatility" and momentum > 0:
        signal = "quiet_accumulation"
    else:
        signal = "range_or_unclear"
    confidence = max(0.15, min(0.72, abs(momentum) * 4 + max(0.0, 0.04 - vol)))
    return {**base, "signal": signal, "confidence": round(confidence, 4), "regime": regime,
            "telemetry": {"history_points": len(prices), "momentum": round(momentum, 6),
                          "mean_return": regime.get("mean_return"), "volatility": regime.get("return_vol"),
                          "trend": regime.get("trend"), "regime_state": regime_state,
                          "timestamp_basis": "stored_ingestion_time"},
            "rationale": "Descriptive history classification. The heuristic confidence is not a calibrated probability; no future return prediction, target price, or trading recommendation.",
            "mode": "telemetry_combined"}


# ═══════════════════════════════════════════════════════════════
#  SCENARIO ANALYSIS (what-if shocks)
# ═══════════════════════════════════════════════════════════════

def run_scenario(holdings: dict[str, float], scenarios: list[dict]) -> list[dict]:
    holdings = holdings_values(holdings)
    if not isinstance(scenarios, list) or not scenarios or len(scenarios) > 100:
        raise ValueError("scenarios must be a bounded nonempty list")
    total_value = sum(holdings.values())
    results = []

    for scenario in scenarios:
        if not isinstance(scenario, dict):
            raise ValueError("each scenario must be an object")
        name = str(scenario.get("name", "unnamed"))
        shocks = {asset: number(scenario.get(asset, 0.0), "hypothetical shock", minimum=-1, maximum=100) for asset in holdings}
        portfolio_return = 0.0

        for asset, value in holdings.items():
            weight = value / total_value if total_value > 0 else 0
            shock = shocks[asset]
            portfolio_return += weight * shock

        new_value = total_value * (1 + portfolio_return)

        results.append({
            "scenario": name,
            "portfolio_return": round(portfolio_return, 4),
            "current_value": round(total_value, 2),
            "stressed_value": round(new_value, 2),
            "loss": round(total_value - new_value, 2),
            "max_component_shock": round(min(shocks.values()), 4),
            "note": "Hypothetical scenario. Not a prediction.",
        })

    return results


# ═══════════════════════════════════════════════════════════════
#  SIGNAL ENSEMBLE (multi-source weighted combination)
# ═══════════════════════════════════════════════════════════════

def run_signal_ensemble(signals: list[dict]) -> dict:
    if not isinstance(signals, list) or len(signals) > 500:
        raise ValueError("signals must be a bounded list")
    if not signals:
        return {"ensemble_signal": "no_signals", "confidence": 0.0, "confidence_kind": "heuristic_not_probability"}
    clean = []
    for signal in signals:
        if not isinstance(signal, dict):
            raise ValueError("each signal must be an object")
        clean.append({"name": str(signal.get("name", "")),
                      "direction": number(signal.get("direction"), "direction", minimum=-1, maximum=1),
                      "confidence": number(signal.get("confidence", 0.5), "heuristic weight", minimum=0, maximum=1)})
    signals = clean
    total_weight = sum(s["confidence"] for s in signals)
    if total_weight == 0:
        return {"ensemble_signal": "no_confidence", "confidence": 0.0, "confidence_kind": "heuristic_not_probability"}

    weighted_direction = sum(
        s.get("direction", 0) * s.get("confidence", 0.5) for s in signals
    ) / total_weight

    if weighted_direction > 0.2:
        ensemble = "bullish"
    elif weighted_direction < -0.2:
        ensemble = "bearish"
    else:
        ensemble = "neutral"

    directions = [s.get("direction", 0) for s in signals]
    agreement = abs(sum(directions)) / max(len(directions), 1)
    ensemble_confidence = min(0.85, (abs(weighted_direction) * 0.5 + agreement * 0.5))

    return {
        "ensemble_signal": ensemble,
        "weighted_direction": round(weighted_direction, 4),
        "agreement_score": round(agreement, 4),
        "confidence": round(ensemble_confidence, 4),
        "signal_count": len(signals),
        "confidence_kind": "heuristic_not_probability",
        "signals_used": [{"name": s.get("name"), "direction": s.get("direction"),
                          "confidence": s.get("confidence")} for s in signals],
        "note": "Descriptive aggregation of caller-supplied heuristic weights; agreement is not independent validation or calibrated probability. Not a trading recommendation.",
    }


# ═══════════════════════════════════════════════════════════════
#  RISK BUDGET (with HHI concentration index)
# ═══════════════════════════════════════════════════════════════

def compute_risk_budget(
    holdings: dict[str, float],
    max_drawdown: float = 0.15,
    risk_free_rate: float = 0.045,
) -> dict:
    holdings = holdings_values(holdings)
    max_drawdown = number(max_drawdown, "drawdown fraction", minimum=0, maximum=1)
    risk_free_rate = number(risk_free_rate, "assumed risk-free rate", minimum=-1, maximum=1)
    total = sum(holdings.values())

    weights = {k: v / total for k, v in holdings.items()}
    max_loss = total * max_drawdown

    hhi = sum(w ** 2 for w in weights.values())
    effective_positions = 1.0 / hhi if hhi > 0 else len(holdings)

    return {
        "total_value": round(total, 2),
        "weights": {k: round(v, 4) for k, v in weights.items()},
        "max_drawdown_pct": max_drawdown,
        "max_loss_absolute": round(max_loss, 2),
        "risk_free_rate": risk_free_rate,
        "concentration_hhi": round(hhi, 4),
        "effective_positions": round(effective_positions, 2),
        "concentration_risk": max(weights.values()) > 0.40,
        "top_holding": max(weights, key=weights.get),
        "asset_count": len(holdings),
        "note": "Assumed loss budget and concentration arithmetic only, not measured drawdown, VaR, or financial advice.",
    }


# ═══════════════════════════════════════════════════════════════
#  PAPER TRADING
# ═══════════════════════════════════════════════════════════════

def create_paper_portfolio(db_path, user_id: str, name: str, holdings: dict[str, float]) -> dict:
    holdings = holdings_values(holdings)
    pid = str(uuid.uuid4())
    now = utc_now()
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO portfolio_scenarios (id, user_id, name, holdings_json, is_paper, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, 1, ?, ?)",
            (pid, user_id, name, json.dumps(holdings), now, now),
        )
    audit(db_path, "portfolio_create", user_id, pid, {"name": name, "holdings": holdings})
    return {"portfolio_id": pid, "name": name, "holdings": holdings, "is_paper": True, "created_at": now}


def list_paper_portfolios(db_path, user_id: str) -> list[dict]:
    with get_db(db_path) as conn:
        rows = conn.execute(
            "SELECT id, name, holdings_json, performance_json, created_at, updated_at "
            "FROM portfolio_scenarios WHERE user_id = ? AND is_paper = 1 ORDER BY updated_at DESC",
            (user_id,),
        ).fetchall()
    return [{
        "portfolio_id": r["id"], "name": r["name"],
        "holdings": json.loads(r["holdings_json"]),
        "performance": json.loads(r["performance_json"]) if r["performance_json"] else None,
        "created_at": r["created_at"], "updated_at": r["updated_at"],
    } for r in rows]


# ═══════════════════════════════════════════════════════════════
#  FORECAST RUN (audited, multiplexed dispatcher)
# ═══════════════════════════════════════════════════════════════

def create_forecast_run(db_path, user_id: str, run_type: str, input_data: dict) -> dict:
    """Validate and calculate read-only research before writing a completed receipt."""
    if not isinstance(input_data, dict):
        raise ValueError("forecast input must be an object")
    if run_type == "regime_detection" and "prices" in input_data:
        output = detect_regime(input_data["prices"], input_data.get("window", 20), input_data.get("sampling", "unspecified"))
    elif run_type == "telemetry_forecast" and {"asset_type", "symbol"} <= input_data.keys():
        output = forecast_from_history(db_path, input_data["asset_type"], input_data["symbol"],
                                       input_data.get("horizon", "observations_only"), as_of=input_data.get("as_of"))
    elif run_type == "scenario" and {"holdings", "scenarios"} <= input_data.keys():
        output = run_scenario(input_data["holdings"], input_data["scenarios"])
    elif run_type == "signal_ensemble" and "signals" in input_data:
        output = run_signal_ensemble(input_data["signals"])
    elif run_type == "risk_budget" and "holdings" in input_data:
        output = compute_risk_budget(input_data["holdings"], input_data.get("max_drawdown", 0.15),
                                     input_data.get("risk_free_rate", 0.045))
    else:
        raise ValueError("required research inputs missing or research mode unimplemented")
    run_id = str(uuid.uuid4()); now = utc_now()
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO forecast_runs (id,user_id,run_type,input_json,output_json,status,created_at,completed_at) "
            "VALUES (?,?,?,?,?,'completed',?,?)",
            (run_id,user_id,run_type,json.dumps(input_data,allow_nan=False),json.dumps(output,allow_nan=False),now,now),
        )
        # Keep the computation receipt and audit record in the same transaction.
        conn.execute(
            "INSERT INTO audit_log (event_type,actor,target,detail_json,created_at) VALUES (?,?,?,?,?)",
            ("forecast_create",user_id,run_id,json.dumps({"type":run_type}),now),
        )
    return {"run_id": run_id, "run_type": run_type, "status": "completed", "output": output}
