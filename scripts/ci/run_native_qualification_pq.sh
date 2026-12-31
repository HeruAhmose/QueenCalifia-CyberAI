#!/bin/bash
set -euo pipefail
python -I -B /opt/queen-califia/scripts/ci/check_native_isolation_canary.py
mkdir -p /tmp/qc-run /tmp/qc-home
cp -a --no-preserve=ownership /opt/queen-califia/. /tmp/qc-run/
cd /tmp/qc-run
export HOME=/tmp/qc-home PYTHONPATH=/tmp/qc-run/scripts/ci:/tmp/qc-run PYTHONDONTWRITEBYTECODE=1
export QC_PRODUCTION=0 QC_NO_AUTH=0 QC_NATIVE_SCOPE=pq QC_ALLOW_SIMULATED_PQ=0
python - <<'PY'
from engines.quantum_engine import HAS_OQS
import oqs
assert HAS_OQS
print("QC_NATIVE_PQ_BACKEND",oqs.oqs_version(),oqs.oqs_python_version())
print("QC_NATIVE_PQ_ENABLED_KEM",oqs.get_enabled_kem_mechanisms())
print("QC_NATIVE_PQ_ENABLED_SIG",oqs.get_enabled_sig_mechanisms())
PY
# Only the nine previously unavailable cryptographic tests. No red-team,
# external scanner, worker, deployed identity or live key vault.
python -m pytest -p qc_native_full_guard -p no:cacheprovider -q --tb=line --junitxml=/tmp/pq.xml \
 tests/test_v35_purple_quantum.py::TestQuantumLatticeKeys \
 tests/test_v35_purple_quantum.py::TestQuantumKeyVault::test_generate_and_store \
 tests/test_v35_purple_quantum.py::TestQuantumKeyVault::test_rotate_key \
 tests/test_v35_purple_quantum.py::TestQuantumKeyVault::test_revoke \
 tests/test_v35_purple_quantum.py::TestQuantumReadiness::test_assessment_with_vault
python - <<'PY'
import xml.etree.ElementTree as E, json
cases=list(E.parse('/tmp/pq.xml').iter('testcase'))
assert len(cases)==9
assert all(all(t.find(k) is None for k in ('error','failure','skipped')) for t in cases)
print("QC_NATIVE_PQ_NINE_PASS "+json.dumps([t.attrib['name'] for t in cases]))
PY
