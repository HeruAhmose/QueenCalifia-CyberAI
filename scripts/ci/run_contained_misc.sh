#!/bin/bash
set -euo pipefail
python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py
[[ "${2:-}" =~ ^[0-9a-f]{40}$ ]]
export QC_CI_SOURCE_COMMIT="$2"
mkdir -p /tmp/qc-run /tmp/qc-home
cp -a --no-preserve=ownership /qc-src/. /tmp/qc-run/
cd /tmp/qc-run
export HOME=/tmp/qc-home PYTHONPATH=/tmp/qc-run/scripts/ci:/tmp/qc-run PYTHONDONTWRITEBYTECODE=1
export QC_PRODUCTION=0 QC_NO_AUTH=0 QC_NATIVE_SCOPE=misc
case "${1:-}" in
 research)
  python - <<'PY'
import sys,runpy
import qc_native_full_guard as guard
from qc_native_pytest_guard import DENIED
guard.pytest_configure(None)
sys.argv=["scripts/ci/check_research_quant_contract.py","--receipt"]
runpy.run_path(sys.argv[0],run_name="__main__")
assert not DENIED,DENIED
print("QC_NATIVE_TEST_GUARD_DENIED_COUNT=0")
PY
  ;;
 managed)
  python scripts/ci/check_managed_free_deployment.py
  python -m pytest -p qc_native_full_guard -p no:cacheprovider -q tests/test_managed_runtime_gate.py tests/test_celery_redis_compat.py
  ;;
 training)
  python - <<'PY'
import runpy
import qc_native_full_guard as guard
from qc_native_pytest_guard import DENIED
guard.pytest_configure(None)
runpy.run_path("/tmp/qc-run/scripts/ci/run_contained_training_harness.py",run_name="__main__")
assert not DENIED,DENIED
print("QC_NATIVE_TEST_GUARD_DENIED_COUNT=0")
PY
  ;;
 *) echo "invalid contained scope" >&2;exit 2;;
esac
echo 'QC_CONTAINED_MISC_PASS'
