"""Passive, independently contained HTTP smoke using the pinned real Gunicorn."""
import os, sys, pathlib, secrets, subprocess, time, urllib.request, json, re
import qc_native_full_guard as guard
import qc_native_pytest_guard as base
ROOT=pathlib.Path("/tmp/qc-run")
assert ROOT.is_dir()
if len(sys.argv)>1 and sys.argv[1]=="server":
    original=base.deny
    def recorded(kind):
        print("QC_NATIVE_SMOKE_UNEXPECTED_GUARD_DENIAL="+kind, file=sys.stderr, flush=True)
        original(kind)
    base.deny=recorded
    guard.pytest_configure(None)
    os.chdir(ROOT/"backend")
    sys.path.insert(0,str(ROOT/"backend"))
    from app import app
    from scripts.ci.check_dashboard_mount import assert_dashboard_mount
    assert assert_dashboard_mount(app)==45
    rules={r.rule for r in app.url_map.iter_rules()}
    assert {"/healthz","/api/vulns/scan","/api/v1/evolution/status"} <= rules
    from gunicorn.app.wsgiapp import run
    sys.argv=["gunicorn","app:app","--bind","127.0.0.1:18000","--workers","1","--threads","2","--timeout","30","--keep-alive","5","--graceful-timeout","10"]
    run()
    raise SystemExit
for k in ("DATABASE_URL","QC_DATABASE_URL","QC_REDIS_URL","QC_CELERY_BROKER_URL","QC_CELERY_RESULT_BACKEND"):
    assert not os.environ.get(k)
env=dict(os.environ,QC_PRODUCTION="0",QC_NO_AUTH="0",QC_ALLOW_INSECURE_BOOTSTRAP="0",
    QC_API_KEY=secrets.token_urlsafe(32),QC_ADMIN_KEY=secrets.token_urlsafe(32),
    QC_API_KEY_PEPPER=secrets.token_urlsafe(32),QC_AUDIT_HMAC_KEY=secrets.token_urlsafe(32),
    QC_API_KEYS_FILE=str(ROOT/"fixture-keys.json"),QC_AUDIT_LOG_FILE=str(ROOT/"fixture-audit.jsonl"),
    QC_SCAN_ALLOWLIST="127.0.0.0/8",QC_DENY_PUBLIC_TARGETS="1",QC_AUTO_LEARNING_ENABLED="0",QC_NATIVE_SCOPE="smoke")
expected=re.search(r"^gunicorn==([^\s;]+)",(ROOT/"backend/requirements.txt").read_text(),re.M).group(1)
installed=subprocess.check_output(["gunicorn","--version"],text=True).strip()
assert installed in (f"gunicorn (version {expected})",f"gunicorn {expected}")
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
log=pathlib.Path("/tmp/qc-native-gunicorn.log")
def get(path,origin=None):
    headers={} if origin is None else {"Origin":origin}
    return opener.open(urllib.request.Request("http://127.0.0.1:18000"+path,headers=headers),timeout=2)
with log.open("w") as f:
    proc=subprocess.Popen([sys.executable,str(ROOT/"scripts/ci/verify_native_gunicorn.py"),"server"],env=env,stdout=f,stderr=subprocess.STDOUT)
    try:
        for _ in range(30):
            assert proc.poll() is None,"Gunicorn exited before health"
            try:
                with get("/healthz") as r:
                    assert r.status==200 and r.read(65536)
                    break
            except (OSError,urllib.error.URLError):time.sleep(1)
        else:raise AssertionError("Gunicorn health deadline")
        with get("/api/config","http://localhost:5173") as r:
            assert r.status==200 and r.headers.get("Access-Control-Allow-Origin")=="http://localhost:5173"
            assert r.headers.get("Access-Control-Allow-Credentials") is None
        with get("/api/config","https://untrusted.example") as r:
            assert r.status==200 and r.headers.get("Access-Control-Allow-Origin") is None
    finally:
        proc.terminate()
        try:proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait();raise
assert proc.returncode==0,proc.returncode
assert "QC_NATIVE_TEST_GUARD_ARMED" in log.read_text()
assert "QC_NATIVE_SMOKE_UNEXPECTED_GUARD_DENIAL=" not in log.read_text()
print("QC_NATIVE_SMOKE_GUARD_DENIED_COUNT=0")
print("QC_NATIVE_SMOKE_PASS "+json.dumps({"gunicorn":expected,"health":200,"cors_approved":True,"cors_denied":True,"credentials_header_absent":True,"server_exit":proc.returncode,"actual_mounted_pairs":45}))
