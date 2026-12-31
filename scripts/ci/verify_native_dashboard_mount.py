"""Mounted actual passive dashboard and backend, in verified private loopback only."""
import http.server, urllib.request, urllib.error, pathlib, functools, os, sys, json, threading, secrets, time
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright
import qc_native_pytest_guard as guard
ROOT=pathlib.Path.cwd()
# The containment canary ran before any authority exists. These are fresh synthetic
# fixture-only values; never log them, and never connect to production databases.
for k in ("DATABASE_URL","QC_DATABASE_URL","QC_REDIS_URL","QC_CELERY_BROKER_URL","QC_CELERY_RESULT_BACKEND"):
    assert not os.environ.get(k)
fixture_key=secrets.token_urlsafe(32)
os.environ.update(QC_PRODUCTION="0", QC_NO_AUTH="0", QC_ALLOW_INSECURE_BOOTSTRAP="0",
    QC_API_KEY=fixture_key, QC_ADMIN_KEY=secrets.token_urlsafe(32),
    QC_API_KEY_PEPPER=secrets.token_urlsafe(32), QC_AUDIT_HMAC_KEY=secrets.token_urlsafe(32),
    QC_API_KEYS_FILE=str(ROOT/"fixture-keys.json"), QC_AUDIT_LOG_FILE=str(ROOT/"fixture-audit.jsonl"),
    QC_SCAN_ALLOWLIST="127.0.0.0/8", QC_DENY_PUBLIC_TARGETS="1", QC_AUTO_LEARNING_ENABLED="0",
    QC_NATIVE_SCOPE="browser")
guard.pytest_configure(None)
# Import actual backend entrypoint from its normal launch directory, not root app alone.
os.chdir(ROOT/"backend");sys.path.insert(0,str(ROOT/"backend"))
from app import app
from scripts.ci.check_dashboard_mount import assert_dashboard_mount
from werkzeug.serving import make_server
mounted=assert_dashboard_mount(app)
assert mounted==45
server=make_server("127.0.0.1",0,app,threaded=True)
backend=server.socket.getsockname()[1]
thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
dist=pathlib.Path("/qc-frontend-dist")
assert (dist/"index.html").is_file()
class Proxy(http.server.SimpleHTTPRequestHandler):
    def __init__(self,*a,**k):super().__init__(*a,directory=str(dist),**k)
    def log_message(self,*a):pass
    def do_GET(self):
        if not self.path.startswith("/api/") and not self.path.startswith("/healthz"):
            return super().do_GET()
        # Only GET requests through this fixture. Never forward browser cookies.
        h={}
        if self.headers.get("X-QC-API-Key"):h["X-QC-API-Key"]=self.headers["X-QC-API-Key"]
        req=urllib.request.Request("http://127.0.0.1:"+str(backend)+self.path,headers=h,method="GET")
        try:
            r=urllib.request.urlopen(req,timeout=10);code=r.status;body=r.read(65536);mime=r.headers.get("Content-Type","application/json")
        except urllib.error.HTTPError as r:
            code=r.code;body=r.read(65536);mime=r.headers.get("Content-Type","application/json")
        self.send_response(code);self.send_header("Content-Type",mime);self.end_headers();self.wfile.write(body)
    def do_POST(self):
        # Any mutation is out of scope; deny and record.
        self.server.mutations+=1;self.send_response(405);self.end_headers()
proxy=http.server.ThreadingHTTPServer(("127.0.0.1",0),Proxy);proxy.mutations=0
pt=threading.Thread(target=proxy.serve_forever,daemon=True);pt.start()
origin="http://127.0.0.1:"+str(proxy.server_port)
receipts=[];blocked=[];errors=[]
try:
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True,args=["--disable-background-networking","--disable-sync","--no-first-run","--disable-component-update","--no-sandbox"])
        for width,height in ((320,568),(390,844),(1440,900)):
            context=browser.new_context(viewport={"width":width,"height":height})
            page=context.new_page()
            def route(r):
                u=urlsplit(r.request.url)
                if u.scheme in ("data","blob","about") or (u.scheme=="http" and u.hostname=="127.0.0.1" and u.port==proxy.server_port):
                    r.continue_()
                else:
                    blocked.append((u.scheme,u.hostname or ""))
                    r.abort()
            page.route("**/*",route)
            page.on("pageerror",lambda e:errors.append(type(e).__name__))
            page.goto(origin+"/?command=1",wait_until="domcontentloaded",timeout=30000)
            page.wait_for_function("document.body && document.body.innerText.toUpperCase().includes('COMMAND FIELD')",timeout=30000)
            # Actual source-mounted UI and same-origin browser fetch; no writes/scans.
            def get(path,key=None):
                return page.evaluate("""async ({path,key}) => {const r=await fetch(path,{headers:key?{'X-QC-API-Key':key}:{}});let v={};try{v=await r.json()}catch{};return {status:r.status,held:v.error==='quantum_vault_unqualified',active:v.key_vault_active===true}}""",{"path":path,"key":key})
            config=get("/api/config")
            denied=get("/api/v1/quantum/readiness")
            held=get("/api/v1/quantum/readiness",fixture_key)
            geom=page.evaluate("({viewport:innerWidth,body:document.documentElement.scrollWidth})")
            assert config["status"]==200 and denied["status"] in (401,403) and held["status"]==503 and held["held"] and held["active"] is False
            assert geom["body"]<=geom["viewport"]+1, f"horizontal overflow at {width}"
            receipts.append({"viewport":[width,height],"command_field":True,"config":config["status"],
                             "missing_credential_denial":denied["status"],"fixture_credential_vault_held":held["status"],
                             "horizontal_overflow":geom["body"]-geom["viewport"]})
            context.close()
        browser.close()
    assert proxy.mutations==0,"unexpected mutation"
    assert not errors,"browser page error"
    assert not guard.DENIED,"unexpected runtime guard denial"
    print("QC_NATIVE_MOUNTED_BROWSER=PASS "+json.dumps({
        "actual_mounted_route_method_pairs":mounted,"viewports":receipts,
        "blocked_nonlocal_browser_requests":len(blocked),"page_errors":len(errors),
        "mutations":proxy.mutations,"guard_denials":len(guard.DENIED),
        "browser_engine":"Chromium headless","scope":"same-origin GET fixture only; no actual model/scanner/worker or remediation",
    },sort_keys=True))
finally:
    proxy.shutdown();proxy.server_close();pt.join(timeout=5)
    server.shutdown();server.server_close();thread.join(timeout=5)
    print("QC_NATIVE_MOUNTED_BROWSER_CLEANUP",{"proxy_alive":pt.is_alive(),"backend_alive":thread.is_alive(),"guard_denials":guard.DENIED})
    assert not pt.is_alive() and not thread.is_alive()
