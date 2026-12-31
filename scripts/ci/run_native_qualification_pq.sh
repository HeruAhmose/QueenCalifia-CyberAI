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
assert oqs.oqs_version() == "0.16.0", "unexpected native C library"
assert oqs.oqs_python_version() == "0.16.0.2", "unexpected Python wrapper"
print("QC_NATIVE_PQ_BACKEND",oqs.oqs_version(),oqs.oqs_python_version())
print("QC_NATIVE_PQ_ENABLED_KEM",oqs.get_enabled_kem_mechanisms())
print("QC_NATIVE_PQ_ENABLED_SIG",oqs.get_enabled_sig_mechanisms())
PY
# All original quantum-only controls plus the new real recovery/negative cases.
# No red-team, external scanner, worker, deployed identity or live key vault.
python -m pytest -p qc_native_full_guard -p no:cacheprovider -q --tb=line --junitxml=/tmp/pq.xml \
 tests/test_v35_purple_quantum.py::TestQuantumEntropy \
 tests/test_v35_purple_quantum.py::TestQuantumLatticeKeys \
 tests/test_v35_purple_quantum.py::TestQuantumKeyVault \
 tests/test_v35_purple_quantum.py::TestQuantumReadiness \
 tests/test_pq_isolated_recovery.py
python - <<'PY2'
import xml.etree.ElementTree as E, json
cases=list(E.parse('/tmp/pq.xml').iter('testcase'))
assert len(cases)==41, len(cases)
assert all(all(t.find(k) is None for k in ('error','failure','skipped')) for t in cases)
print("QC_NATIVE_PQ_NINE_PASS 9")
print("QC_NATIVE_PQ_CORRECTIONS_PASS "+json.dumps([t.attrib['name'] for t in cases]))
PY2
# Independently exercise the dependency's patched boundary itself, after the
# unchanged 41-case QC suite. Benign synthetic malformed inputs only, no exploit.
python - <<'PY2'
import hmac
import qc_native_pytest_guard as guard
guard.pytest_configure(None)
import oqs
assert oqs.oqs_version() == "0.16.0"
assert oqs.oqs_python_version() == "0.16.0.2"
passed = 0
def reject(fn):
    global passed
    try:
        fn()
    except ValueError:
        passed += 1
    else:
        raise RuntimeError("patched library unexpectedly accepted malformed fixture input")
with oqs.Signature("ML-DSA-65") as sign:
    pub = sign.generate_keypair()
    msg = b"patched dependency fixture"
    signed = sign.sign(msg)
    assert sign.verify(msg, signed, pub)
    passed += 1
    for bad_len in (0, 32, len(pub)-1, len(pub)+1):
        reject(lambda: sign.verify(msg, signed, bytes(bad_len)))
    n = sign.details["length_secret_key"]
    for bad_len in (0, 32, n-1, n+1):
        reject(lambda: oqs.Signature("ML-DSA-65", secret_key=bytes(bad_len)))
with oqs.KeyEncapsulation("ML-KEM-768") as kem:
    pub = kem.generate_keypair()
    ct, shared = kem.encap_secret(pub)
    assert hmac.compare_digest(shared, kem.decap_secret(ct))
    passed += 1
    for bad_len in (0, 32, len(pub)-1, len(pub)+1):
        reject(lambda: kem.encap_secret(bytes(bad_len)))
    for bad_len in (0, 32, len(ct)-1, len(ct)+1):
        reject(lambda: kem.decap_secret(bytes(bad_len)))
    n = kem.details["length_secret_key"]
    for bad_len in (0, 32, n-1, n+1):
        reject(lambda: oqs.KeyEncapsulation("ML-KEM-768", secret_key=bytes(bad_len)))
assert passed == 22 and not guard.DENIED
print("QC_NATIVE_PQ_PATCHED_DEPENDENCY_PASS", passed)
PY2
