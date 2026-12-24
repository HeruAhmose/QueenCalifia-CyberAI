"""
QC OS — Market Intelligence (merged)
Production-quality SEC/ECB/Kraken adapters + SHA-256 cache + market history persistence.
"""
from __future__ import annotations
import csv, hmac, io, json, re
from datetime import date, datetime, timezone, timedelta
import requests as http

from core.database import MARKET_FX_QUOTE_CONVENTION, get_db, utc_now, json_dumps, sha256, save_market_snapshot, get_market_history
from ..forecast.validation import number, price

TIMEOUT = 12

def _json_get(url, *, params=None, headers=None):
    r = http.get(url, params=params, headers=headers, timeout=TIMEOUT); r.raise_for_status(); return r.json()

def _text_get(url, *, params=None, headers=None):
    r = http.get(url, params=params, headers=headers, timeout=TIMEOUT); r.raise_for_status(); return r.text

# ── Cache ─────────────────────────────────────────────────────
def _cache_get(db_path, source_id, query_key):
    with get_db(db_path) as c:
        row = c.execute("SELECT data_json,expires_at,fetched_at,hash_sha256 FROM source_cache WHERE source_id=? AND query_key=? ORDER BY fetched_at DESC,id DESC LIMIT 1",
                        (source_id, query_key)).fetchone()
    if not row or row["expires_at"] < utc_now():
        return None
    if not hmac.compare_digest(sha256(row["data_json"]), row["hash_sha256"]):
        return None
    try:
        data = json.loads(row["data_json"])
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    # Older valid cache entries predate the explicit ingestion timestamp.
    data.setdefault("fetched_at", row["fetched_at"])
    return data

def _cache_set(db_path, source_id, query_key, data, ttl_minutes=15):
    now = utc_now(); data.setdefault("fetched_at", now); dj = json_dumps(data)
    exp = (datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)).replace(microsecond=0).isoformat()
    with get_db(db_path) as c:
        c.execute("INSERT INTO source_cache (source_id,query_key,data_json,fetched_at,expires_at,hash_sha256) VALUES (?,?,?,?,?,?)",
                  (source_id, query_key, dj, now, exp, sha256(dj)))

# ── Coinbase ──────────────────────────────────────────────────
def fetch_coinbase(settings, symbol):
    pid = symbol.replace("/", "-").upper()
    cached = _cache_get(settings.db_path, "coinbase", pid)
    if cached:
        return cached
    d = _json_get(f"{settings.coinbase_base_url}/products/{pid}/ticker")
    result = {"asset_type": "crypto", "symbol": pid, "source": "coinbase",
              "price": price(d["price"]), "quote_ccy": pid.split("-")[-1] if "-" in pid else None, "raw": d}
    _cache_set(settings.db_path, "coinbase", pid, result, settings.cache_ttl_minutes)
    return result

# ── Kraken ────────────────────────────────────────────────────
def fetch_kraken(settings, symbol):
    pair = symbol.replace("/", "").replace("-", "").upper()
    cached = _cache_get(settings.db_path, "kraken", pair)
    if cached:
        return cached
    d = _json_get(f"{settings.kraken_base_url}/0/public/Ticker", params={"pair": pair})
    if d.get("error"): raise ValueError(", ".join(d["error"]))
    result_data = next(iter(d["result"].values()))
    result = {"asset_type": "crypto", "symbol": pair, "source": "kraken",
              "price": price(result_data["c"][0]), "quote_ccy": pair[-3:] if len(pair) >= 6 else None, "raw": result_data}
    _cache_set(settings.db_path, "kraken", pair, result, settings.cache_ttl_minutes)
    return result

# ── ECB Forex ─────────────────────────────────────────────────
def fetch_ecb_fx(settings, symbol):
    # ECB reference rates are foreign-currency units per EUR:
    # https://www.ecb.europa.eu/stats/policy_and_exchange_rates/euro_reference_exchange_rates/html/index.en.html
    pair = symbol.strip().replace("-", "/").upper()
    if not re.fullmatch(r"[A-Z]{3}/[A-Z]{3}", pair):
        raise ValueError("forex symbols must use BASE/QUOTE, such as EUR/USD")
    base, quote = pair.split("/")
    if (base == "EUR") == (quote == "EUR"):
        raise ValueError("only EUR-base and EUR-quote reference pairs supported")
    foreign = quote if base == "EUR" else base
    series = f"D.{foreign}.EUR.SP00.A"
    cache_key = f"quote-v2:{pair}"
    cached = _cache_get(settings.db_path, "ecb_data", cache_key)
    if cached and cached.get("symbol") == pair and cached.get("base_ccy") == base and cached.get("quote_ccy") == quote and cached.get("series_key") == series and cached.get("quote_convention") == MARKET_FX_QUOTE_CONVENTION:
        try:
            price(cached["price"])
            rate = price(cached["reference_rate"])
            observed = date.fromisoformat(cached["timestamp"])
            expected_id = sha256(json_dumps([series, observed.isoformat(), rate, pair, MARKET_FX_QUOTE_CONVENTION]))
            if cached.get("source_observation_id") == expected_id and cached["price"] == price(rate if base == "EUR" else 1/rate):
                return cached
        except (ValueError, KeyError, TypeError):
            pass
    csv_text = _text_get(f"{settings.ecb_base_url}/EXR/{series}",
                         params={"lastNObservations": 5, "format": "csvdata"}, headers={"Accept": "text/csv"})
    observations = {}
    for row in csv.DictReader(io.StringIO(csv_text)):
        fields = {k.lower(): v for k, v in row.items() if isinstance(k, str)}
        try:
            observed = date.fromisoformat(fields.get("time_period") or "")
            rate = price(fields.get("obs_value"))
        except (ValueError, TypeError):
            continue
        if observed > datetime.now(timezone.utc).date():
            continue
        if observed in observations and observations[observed][0] != rate:
            raise ValueError("ambiguous ECB observations")
        observations[observed] = (rate, row)
    if not observations:
        raise ValueError("no valid dated ECB reference observation returned")
    observed = max(observations)
    rate, row = observations[observed]
    result = {"asset_type": "forex", "symbol": pair, "source": "ecb",
              "price": price(rate if base == "EUR" else 1 / rate),
              "base_ccy": base, "quote_ccy": quote, "series_key": series,
              "quote_convention": MARKET_FX_QUOTE_CONVENTION,
              "reference_rate": rate, "reference_rate_unit": f"{foreign}/EUR",
              "source_observation_id": sha256(json_dumps([series, observed.isoformat(), rate, pair, MARKET_FX_QUOTE_CONVENTION])),
              "timestamp": observed.isoformat(), "raw": row,
              "note": "ECB informational reference rate, not an executable market quote."}
    _cache_set(settings.db_path, "ecb_data", cache_key, result, settings.cache_ttl_minutes)
    return result

# ── SEC EDGAR ─────────────────────────────────────────────────
def fetch_sec_intel(settings, ticker):
    h = {"User-Agent": settings.sec_user_agent, "Accept": "application/json"}
    idx = _json_get("https://www.sec.gov/files/company_tickers.json", headers=h)
    rec = None
    for v in idx.values():
        if str(v.get("ticker", "")).upper() == ticker.upper(): rec = v; break
    if not rec: raise ValueError(f"ticker not found: {ticker}")
    cik = str(rec["cik_str"]).zfill(10)
    subs = _json_get(f"https://data.sec.gov/submissions/CIK{cik}.json", headers=h)
    recent = subs.get("filings", {}).get("recent", {})
    lf = None
    ans = recent.get("accessionNumber", [])
    if ans:
        lf = {"accession_number": ans[0], "form": recent.get("form", [None])[0],
              "filing_date": recent.get("filingDate", [None])[0], "primary_document": recent.get("primaryDocument", [None])[0]}
    return {"asset_type": "stock", "symbol": ticker.upper(), "source": "sec", "kind": "company_intel",
            "issuer": subs.get("name"), "cik": cik, "sic": subs.get("sic"),
            "sic_description": subs.get("sicDescription"), "latest_filing": lf,
            "note": "SEC is for issuer/filing intelligence, not licensed live pricing."}

# ── FRED ──────────────────────────────────────────────────────
def fetch_fred(settings, series_id):
    if not settings.fred_api_key: raise ValueError("FRED_API_KEY not configured")
    cached = _cache_get(settings.db_path, "fred_api", series_id.upper())
    if cached:
        return cached
    d = _json_get("https://api.stlouisfed.org/fred/series/observations",
                  params={"series_id": series_id, "api_key": settings.fred_api_key,
                          "file_type": "json", "sort_order": "desc", "limit": 5})
    obs = d.get("observations", [])
    if not obs: raise ValueError(f"no FRED data for {series_id}")
    latest = obs[0]
    result = {"asset_type": "macro", "symbol": series_id.upper(), "source": "fred",
              "latest_value": latest.get("value"), "timestamp": latest.get("date"), "raw": latest, "confidence": 0.98, "confidence_kind": "configured_source_prior_not_measured_accuracy"}
    _cache_set(settings.db_path, "fred_api", series_id.upper(), result, settings.cache_ttl_minutes)
    return result

# ── Nasdaq ────────────────────────────────────────────────────
def fetch_nasdaq(settings, dataset, limit=30):
    if not settings.nasdaq_api_key: raise ValueError("NASDAQ_API_KEY not configured")
    cache_key = f"{dataset}:{limit}"
    cached = _cache_get(settings.db_path, "nasdaq_data", cache_key)
    if cached:
        return cached
    d = _json_get(f"https://data.nasdaq.com/api/v3/datasets/{dataset}.json",
                  params={"api_key": settings.nasdaq_api_key, "rows": limit})
    result = {"source": "nasdaq_data", "dataset": dataset, "data": d.get("dataset", {}),
              "fetched_at": utc_now(), "confidence": 0.96, "confidence_kind": "configured_source_prior_not_measured_accuracy"}
    _cache_set(settings.db_path, "nasdaq_data", cache_key, result, settings.cache_ttl_minutes)
    return result

# ── Unified Snapshot ──────────────────────────────────────────
def get_market_snapshot(settings, asset_type, symbol):
    if asset_type == "crypto":
        try: snap = fetch_coinbase(settings, symbol)
        except Exception: snap = fetch_kraken(settings, symbol)
        save_market_snapshot(settings.db_path, "crypto", snap["symbol"], snap["source"], price(snap["price"]), snap.get("quote_ccy"), snap, recorded_at=snap["fetched_at"])
        return snap
    if asset_type == "forex":
        snap = fetch_ecb_fx(settings, symbol)
        save_market_snapshot(settings.db_path, "forex", snap["symbol"], snap["source"], price(snap["price"]), snap.get("quote_ccy"), snap, recorded_at=snap["fetched_at"])
        return snap
    if asset_type == "stock": return fetch_sec_intel(settings, symbol)
    if asset_type == "macro": return fetch_fred(settings, symbol or settings.default_macro_series)
    raise ValueError(f"unsupported asset_type: {asset_type}")

# ── Portfolio Analysis (with PnL + cost basis) ────────────────
def analyze_portfolio(settings, holdings):
    if not isinstance(holdings, list) or not holdings or len(holdings) > 500:
        raise ValueError("holdings must be a bounded nonempty list")
    normalized = []; total = 0.0
    for item in holdings:
        if not isinstance(item, dict):
            raise ValueError("each holding must be an object")
        sym = str(item.get("symbol", "")).strip().upper()
        at = str(item.get("asset_type", "")).strip().lower()
        if not sym or not at:
            raise ValueError("each holding requires symbol and asset_type")
        units = number(item.get("units"), "units", minimum=0)
        lp = item.get("latest_price")
        cb = item.get("cost_basis")
        price_source, price_as_of = "caller_supplied", None
        if lp is None:
            hist = get_market_history(settings.db_path, at, sym, limit=1, as_of=utc_now())
            if not hist or hist[-1]["price"] is None:
                raise ValueError("research price unavailable; provide a verified quote")
            lp = hist[-1]["price"]
            price_source, price_as_of = hist[-1]["source"], hist[-1]["created_at"]
        lp = price(lp)
        mv = units * lp
        pnl = mv - units * number(cb, "cost basis", minimum=0) if cb is not None else None
        normalized.append({"symbol": sym, "asset_type": at, "units": units, "latest_price": lp,
                           "price_source": price_source, "price_as_of": price_as_of,
                           "market_value": round(mv, 4), "pnl": round(pnl, 4) if pnl is not None else None})
        total += mv
    if total <= 0:
        raise ValueError("portfolio value must be positive")
    for i in normalized: i["weight"] = round(i["market_value"] / total, 6)
    alloc = {}
    for i in normalized: alloc[i["asset_type"]] = alloc.get(i["asset_type"], 0.0) + i["weight"]
    top = max(normalized, key=lambda x: x["weight"])
    return {"portfolio_value": round(total, 4), "holdings": normalized,
            "allocation_by_asset_type": {k: round(v, 6) for k, v in alloc.items()},
            "top_holding": top, "flags": {"concentration_risk": bool(top and top["weight"] >= 0.35),
                                           "trading_enabled": settings.enable_trading},
            "note": "Research-only arithmetic in one common quote unit. Stored quotes are not verified live prices. No trades or recommendations."}

# ── Sources Status ────────────────────────────────────────────
def get_sources_status(settings):
    """Return trusted sources as array from DB with runtime config merged."""
    from core.database import get_db
    with get_db(settings.db_path) as c:
        rows = c.execute(
            "SELECT id, name, base_url, source_type, confidence_score, enabled, last_fetched_at "
            "FROM trusted_sources"
        ).fetchall()
    sources = []
    for r in rows:
        s = dict(r)
        if s["id"] == "fred_api":
            s["configured"] = bool(settings.fred_api_key)
        elif s["id"] == "nasdaq_data":
            s["configured"] = bool(settings.nasdaq_api_key)
        else:
            s["configured"] = True
        s["confidence_kind"] = "configured_source_prior_not_measured_accuracy"
        sources.append(s)
    return {"sources": sources, "trading_enabled": settings.enable_trading}

# ── Quant Optimizer (admin-only, classical + quantum-ready) ───
def run_quant_optimizer(settings, payload):
    """Admin-only score-weight illustration; not a validated optimizer or a trading recommendation."""
    if not isinstance(payload, dict):
        raise ValueError("research payload must be an object")
    candidates = payload.get("candidates", [])
    ra = number(payload.get("risk_aversion", 0.5), "risk aversion", minimum=0, maximum=100)
    if not isinstance(candidates, list) or not 2 <= len(candidates) <= 100:
        raise ValueError("need 2–100 research candidates")
    norm = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            raise ValueError("each candidate must be an object")
        sym = str(candidate.get("symbol", "")).strip().upper()
        if not sym or any(n["symbol"] == sym for n in norm):
            raise ValueError("candidate labels must be present and distinct")
        er = number(candidate.get("expected_return"), "assumed return", minimum=-1, maximum=100)
        risk = number(candidate.get("risk"), "assumed risk", minimum=0, maximum=100)
        if risk == 0:
            raise ValueError("assumed risk must be positive")
        norm.append({"symbol": sym, "expected_return": er, "risk": risk, "score": er - ra * risk})
    raw = [max(0.0, n["score"]) for n in norm]; ss = sum(raw)
    exact = [v / ss for v in raw] if ss > 0 else [1 / len(norm)] * len(norm)
    alloc = []; per = 0.0; pr = 0.0
    for n, w in zip(norm, exact):
        alloc.append({**n, "weight": round(w, 6), "score": round(n["score"], 6)})
        per += w * n["expected_return"]; pr += w * n["risk"]
    return {"mode": "admin_quant_lab", "engine_mode": "classical_fallback",
            "quantum_ready": False, "quantum_status": "unqualified_not_executed",
            "objective_optimized": False, "allocation_rule": "nonnegative_score_weighting" if ss > 0 else "equal_weight_example",
            "trading_enabled": settings.enable_trading, "allocation": alloc,
            "portfolio_expected_return": round(per, 6), "portfolio_risk_score": round(pr, 6),
            "metric_basis": "Weighted arithmetic of caller-supplied assumptions; no covariance, predicted returns, or calibrated risk.",
            "note": "Research-only score-weight illustration. Optional quantum results remain unqualified and are not executed here. No trading recommendation."}
