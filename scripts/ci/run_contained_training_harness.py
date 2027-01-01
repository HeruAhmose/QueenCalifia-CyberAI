"""Run the training harness against the real Flask app with recorded market fixtures.

Two outcomes are required, so a harness that cannot fail is itself a failure:
  1. every phase passes and the process exits 0;
  2. the same harness against the same app with market providers down exits 1.

The app only accepts databases under its own data/ directory, so this must run from a
disposable copy of the source tree, as the CI container does. It refuses a checkout.

Loopback only. No model is connected: this exercises routing, memory, guards and the
deterministic core. It is a regression gate, not a measure of intelligence.
"""
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "qc_sovereign_training.py"
ECB_CSV = "TIME_PERIOD,OBS_VALUE\n2000-01-03,1.25\n"


def fixture_json(url, **_):
    import requests

    if "/products/" in url and url.endswith("/ticker"):
        if "ZZZFAKECOIN999" in url:
            raise requests.HTTPError("fixture: unknown product")
        return {"price": "100.25", "time": "fixture"}
    if url.endswith("/0/public/Ticker"):
        return {"error": ["EQuery:Unknown asset pair"], "result": {}}
    if url.endswith("/company_tickers.json"):
        return {"0": {"ticker": "AAPL", "cik_str": 1}}
    if "/submissions/CIK" in url:
        return {"name": "Fixture issuer", "sic": "0000", "filings": {"recent": {}}}
    raise AssertionError("unplanned provider request: " + url.split("?")[0])


def provider_down(*_, **__):
    import requests

    raise requests.ConnectionError("fixture: provider down")


def harness(port, key, phase):
    env = {**os.environ, "QC_BASE_URL": f"http://127.0.0.1:{port}", "QC_API_KEY": key,
           "QC_ADMIN_KEY": "", "NO_PROXY": "127.0.0.1", "PYTHONUTF8": "1"}
    done = subprocess.run([sys.executable, str(SCRIPT), "--phase", phase, "--no-report"],
                          env=env, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=300)
    print(done.stdout[-6000:])
    return done.returncode


def main():
    if (ROOT / ".git").exists():
        raise SystemExit("refusing to write runtime state into a checkout; run from a disposable copy")
    work = pathlib.Path(tempfile.mkdtemp(prefix="qc-training-"))
    key = secrets.token_urlsafe(32)
    for name in ("DATABASE_URL", "QC_DATABASE_URL", "QC_REDIS_URL", "QC_LLM_URL", "QC_LLM_API_KEY", "FRED_API_KEY",
                 "QC_DB_PATH"):
        os.environ.pop(name, None)
    os.environ.update({
        "QC_PRODUCTION": "0", "QC_NO_AUTH": "0", "QC_API_KEY": key, "QC_ADMIN_KEY": secrets.token_urlsafe(32),
        "QC_API_KEY_PEPPER": secrets.token_urlsafe(32), "QC_AUDIT_HMAC_KEY": secrets.token_urlsafe(32),
        "QC_API_KEYS_FILE": str(work / "keys.json"), "QC_AUDIT_LOG_FILE": str(work / "audit.jsonl"),
        "QC_EVOLUTION_DB": str(work / "evolution.db"),
        "QC_THREAT_INTEL_DB": str(work / "intel.db"), "QC_AUTO_LEARNING_ENABLED": "0",
        "QC_SCAN_ALLOWLIST": "127.0.0.0/8", "QC_DENY_PUBLIC_TARGETS": "1",
    })
    os.chdir(ROOT / "backend")
    sys.path[:0] = [str(ROOT / "backend"), str(ROOT)]
    from app import app
    from modules.market import engine as market
    from werkzeug.serving import make_server

    market._json_get, market._text_get = fixture_json, lambda url, **_: ECB_CSV
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        full = harness(server.server_port, key, "all")
        market._json_get = market._text_get = provider_down
        market._cache_get = lambda *_: None
        broken = harness(server.server_port, key, "functions")
    finally:
        server.shutdown()
    print(f"QC_TRAINING_HARNESS_EXIT full={full} providers_down={broken}")
    if (full, broken) != (0, 1):
        raise SystemExit("training harness contract failed: expected full=0 providers_down=1")
    print("QC_TRAINING_HARNESS_PASS")


if __name__ == "__main__":
    main()
