#!/bin/bash
set -euo pipefail
python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py
mkdir -p /tmp/qc-experience/frontend /tmp/qc-experience/home
cp -a --no-preserve=ownership /qc-src/frontend/. /tmp/qc-experience/frontend/
cp -a --no-preserve=ownership /qc-pages-dist /tmp/qc-experience/frontend/dist
cd /tmp/qc-experience/frontend
export HOME=/tmp/qc-experience/home
test -s dist/qc-assets/idle_avatar_sm.png
test -s dist/qc-assets/idle_avatar_lg.png
find dist/qc-assets -maxdepth 1 -type f | grep -Eq 'sigil|favicon'
chrome="$(python - <<'PY'
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    print(p.chromium.executable_path)
PY
)"
test -x "$chrome"
"$chrome" --headless --no-sandbox --disable-gpu --disable-dev-shm-usage \
    --no-first-run --disable-background-networking \
    --remote-debugging-address=127.0.0.1 --remote-debugging-port=9239 \
    --remote-allow-origins='*' --user-data-dir=/tmp/qc-experience-chrome \
    about:blank >/tmp/qc-experience-chrome.log 2>&1 &
pid=$!
cleanup() { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
trap cleanup EXIT
python - <<'PY'
import urllib.request,time
for i in range(240):
    try:
        with urllib.request.urlopen("http://127.0.0.1:9239/json/version",timeout=1) as r:
            if r.status==200:break
    except OSError:time.sleep(.25)
else:raise SystemExit("contained experience Chromium did not become ready")
PY
node scripts/audit-experience-runtime.mjs
python - <<'PY'
import json,pathlib
p=pathlib.Path('qc-experience-audit.json')
r=json.loads(p.read_text());assert r['failures']==0
assert r['manualLearning']['actualBackendCalls']==0
assert r['conversationMemory']['actualBackendCalls']==0 and r['conversationMemory']['unexpectedMutations']==0
assert r['proofReceipt']['actualBackendOrCitationRequests']==0 and r['proofReceipt']['unexpectedMutations']==0
print("QC_CONTAINED_EXPERIENCE_PASS")
PY
cleanup
trap - EXIT
