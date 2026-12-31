#!/bin/bash
set -euo pipefail
python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py
mkdir -p /tmp/qc-run /tmp/qc-home
cp -a --no-preserve=ownership /qc-src/. /tmp/qc-run/
cd /tmp/qc-run
export HOME=/tmp/qc-home PYTHONPATH=/tmp/qc-run/scripts/ci:/tmp/qc-run PYTHONDONTWRITEBYTECODE=1
export QC_PRODUCTION=0 QC_NO_AUTH=0 QC_NATIVE_SCOPE=redis
export QC_TEST_REDIS_URL=redis://127.0.0.1:6379/15
python -m pytest -p qc_native_full_guard -p no:cacheprovider -q tests/test_budget.py --junitxml=/tmp/budget.xml
python - <<'PY'
import xml.etree.ElementTree as E
r=list(E.parse('/tmp/budget.xml').iter('testcase'))
assert len(r)==1
assert r[0].attrib['name']=='test_budget_enforced_with_redis' and all(r[0].find(x) is None for x in ('error','failure','skipped'))
print('QC_NATIVE_VALKEY_BUDGET=PASS tests.test_budget::test_budget_enforced_with_redis')
PY
