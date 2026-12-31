#!/usr/bin/env bash
set -euo pipefail

# The generic runtime marker and a selected Compose profile are not worker
# qualification. Contained releases cannot start a worker via this entrypoint.
if [[ "${QC_SERVICE_ROLE:-}" == "worker" ]]; then
  echo "Sovereign Edge worker capability held: no trusted qualification authority" >&2
  exit 78
fi

case "${QC_EDGE_RUNTIME_GATE:-0}" in 0|1) ;; *) echo "Sovereign Edge runtime gate is closed: invalid flag" >&2; exit 78 ;; esac
case "${QC_EDGE_API_ONLY:-0}" in 0|1) ;; *) echo "Sovereign Edge runtime gate is closed: invalid profile" >&2; exit 78 ;; esac
if [[ "${QC_EDGE_API_ONLY:-0}" == "1" && "${QC_EDGE_RUNTIME_GATE:-0}" != "1" ]]; then
  echo "Sovereign Edge runtime gate is closed: profile requires gate" >&2; exit 78
fi

if [[ "${QC_EDGE_RUNTIME_GATE:-0}" == "1" ]]; then
  gate="${QC_EDGE_RUNTIME_GATE_FILE:-/var/lib/queen-califia/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED}"
  [[ "$gate" == "/var/lib/queen-califia/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED" ]] || { echo "Sovereign Edge runtime gate is closed: marker path mismatch" >&2; exit 78; }
  here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
  python "$here/check-runtime-marker.py" --authorized "$gate" || { echo "Sovereign Edge runtime gate is closed: missing/invalid authorization marker" >&2; exit 78; }
  python /opt/queen-califia/scripts/edge/validate-runtime-env.py
fi

exec "$@"
