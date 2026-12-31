#!/bin/bash
set -euo pipefail
python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py
mkdir -p /tmp/qc-run /tmp/qc-home
cp -a --no-preserve=ownership /qc-src/. /tmp/qc-run/
cd /tmp/qc-run
export HOME=/tmp/qc-home PYTHONPATH=/tmp/qc-run/scripts/ci:/tmp/qc-run PYTHONDONTWRITEBYTECODE=1
export QC_PRODUCTION=0 QC_NO_AUTH=0 QC_NATIVE_SCOPE=full
# Normal CI's broad suite runs without a native DSN. Native PG is separately verified.
python -m pytest -p qc_native_full_guard -p no:cacheprovider -q --junitxml=/tmp/full.xml
python - <<'PY'
import xml.etree.ElementTree as E,collections,json
root=E.parse('/tmp/full.xml').getroot();out=[]
for t in root.iter('testcase'):
 status='passed'
 for k in ('failure','error','skipped'):
  if t.find(k) is not None:status=k
 out.append({'class':t.attrib.get('classname'),'name':t.attrib.get('name'),'status':status,'reason':t.find('skipped').attrib.get('message','') if t.find('skipped') is not None else ''})
print('QC_NATIVE_FULL_TOTALS='+json.dumps(dict(collections.Counter(t['status'] for t in out)),sort_keys=True))
# Split receipts into batches to prevent truncation of individual log lines.
for i in range(0,len(out),50):print('QC_NATIVE_FULL_RECEIPTS='+json.dumps(out[i:i+50],separators=(',',':')))
PY
echo 'QC_NATIVE_FULL_SUITE_PASS'
