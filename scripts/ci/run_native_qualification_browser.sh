#!/bin/bash
set -euo pipefail
python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py
mkdir -p /tmp/qc-run /tmp/qc-home
cp -a --no-preserve=ownership /qc-src/. /tmp/qc-run/
cd /tmp/qc-run
export HOME=/tmp/qc-home PYTHONPATH=/tmp/qc-run/scripts/ci:/tmp/qc-run PYTHONDONTWRITEBYTECODE=1
python -B scripts/ci/verify_native_dashboard_mount.py
