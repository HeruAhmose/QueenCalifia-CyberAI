#!/bin/bash
set -euo pipefail
echo "QC_NATIVE_RUNTIME_PREFLIGHT=$1"
python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py
mkdir -p /tmp/qc-run
cp -a --no-preserve=ownership /qc-src/. /tmp/qc-run/
cd /tmp/qc-run
export HOME=/tmp/qc-home
mkdir -p "$HOME"
export PYTHONPATH="/tmp/qc-run/scripts/ci:/tmp/qc-run"
export PYTHONDONTWRITEBYTECODE=1
export QC_PRODUCTION=0
export QC_NO_AUTH=0
export QC_NATIVE_SCOPE="$1"
case "$1" in
  scanner)
    # No DB service or other target exists in this network namespace.
    python -m pytest -p qc_native_pytest_guard -p no:cacheprovider -q tests/test_live_scanner.py --junitxml=/tmp/scanner.xml
    echo "QC_NATIVE_SCANNER_LOOPBACK_PASS"
    ;;
  pg16)
    export QC_TEST_POSTGRES_URL='postgresql://queen:queen-ci@127.0.0.1:5432/queen_ci'
    python -m pytest -p qc_native_pytest_guard -p no:cacheprovider -q       tests/test_primary_database_contract.py tests/test_conversation_session_boundary.py       tests/test_dashboard_route_grants.py tests/test_conversation_memory_chronology.py       tests/test_sovereignty_postgres_state.py tests/test_security_engine_postgres_state.py       tests/test_runtime_state_migration.py tests/test_externalized_scanner_state.py       tests/test_externalized_gateway_artifacts.py tests/test_legacy_state_disposition.py       tests/test_production_cutover_evidence.py --junitxml=/tmp/pg16.xml
    echo "QC_NATIVE_PG16_TARGETED_PASS"
    ;;
  pg18)
    export QC_TEST_POSTGRES_URL='postgresql://queen:queen-ci@127.0.0.1:5432/queen_ci'
    python -m pytest -p qc_native_pytest_guard -p no:cacheprovider -q       tests/test_primary_database_contract.py tests/test_sovereignty_postgres_state.py       tests/test_security_engine_postgres_state.py tests/test_externalized_scanner_state.py       tests/test_externalized_gateway_artifacts.py --junitxml=/tmp/pg18.xml
    echo "QC_NATIVE_PG18_TARGETED_PASS"
    ;;
  *) echo "invalid qualification scope" >&2; exit 2;;
esac
python - <<'PY'
import glob, xml.etree.ElementTree as E, json
for f in sorted(glob.glob('/tmp/*.xml')):
    root=E.parse(f).getroot()
    out=[]
    for t in root.iter('testcase'):
        status='passed'
        for k in ('failure','error','skipped'):
            if t.find(k) is not None:status=k
        out.append({'class':t.attrib.get('classname'),'name':t.attrib.get('name'),'status':status,
                    'reason':(t.find('skipped').attrib.get('message','') if t.find('skipped') is not None else '')})
    print('QC_NATIVE_TEST_RECEIPTS='+json.dumps(out,separators=(',',':')))
PY
