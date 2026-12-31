#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-start}"
REPO_ROOT="${QC_EDGE_REPO_ROOT:-/opt/queen-califia}"
STATE_ROOT="${QC_EDGE_STATE_ROOT:-/srv/queen-califia}"
ENV_FILE="${QC_EDGE_ENV_FILE:-$REPO_ROOT/.env.edge}"
COMPOSE_FILE="${QC_EDGE_COMPOSE_FILE:-$REPO_ROOT/deploy/edge/docker-compose.edge.yml}"
AUTH_MARKER="$STATE_ROOT/app/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED"
STATE_HELPER="$REPO_ROOT/scripts/edge/vbox-runtime-state.sh"
MARKER_CHECK="$REPO_ROOT/scripts/edge/check-runtime-marker.py"

[[ "${EUID}" -eq 0 ]] || { echo "Queen Califia runtime control must run as root/systemd." >&2; exit 1; }
[[ -d "$REPO_ROOT" ]] || { echo "missing Queen Califia repository: $REPO_ROOT" >&2; exit 2; }
[[ -x "$STATE_HELPER" ]] || { echo "missing runtime state helper: $STATE_HELPER" >&2; exit 2; }

export QC_EDGE_REPO_ROOT="$REPO_ROOT"
export QC_EDGE_STATE_ROOT="$STATE_ROOT"
export QC_EDGE_ENV_FILE="$ENV_FILE"
export QC_EDGE_COMPOSE_FILE="$COMPOSE_FILE"

signal_state() {
  "$STATE_HELPER" "$1" "${2:-}" || true
}

compose() {
  docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"
}

require_authorization_marker() {
  if ! python3 "$MARKER_CHECK" --authorized "$AUTH_MARKER"; then
    signal_state BLOCKED "runtime authorization gate is closed"
    echo "runtime authorization marker missing/invalid" >&2
    return 78
  fi
}

require_runtime_contract() {
  require_authorization_marker || exit $?
  [[ -f "$ENV_FILE" ]] || {
    signal_state BLOCKED "missing .env.edge"
    echo "missing runtime environment: $ENV_FILE" >&2
    exit 78
  }
  [[ -f "$COMPOSE_FILE" ]] || {
    signal_state FAILED "missing edge compose file"
    echo "missing compose file: $COMPOSE_FILE" >&2
    exit 2
  }


  local rendered
  rendered="$(mktemp)"
  trap 'rm -f "${rendered:-}"' RETURN
  compose config >"$rendered"
  if grep -Eq '^[[:space:]]+ports:' "$rendered"; then
    signal_state FAILED "compose attempted to publish host ports"
    echo "refusing Sovereign Edge runtime with published host ports" >&2
    exit 3
  fi
}

wait_container_health() {
  local name="$1"
  local attempts="${2:-60}"
  local delay="${3:-2}"
  local status=""
  local i
  for i in $(seq 1 "$attempts"); do
    status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$name" 2>/dev/null || true)"
    case "$status" in
      healthy|running) return 0 ;;
      exited|dead) return 1 ;;
    esac
    sleep "$delay"
  done
  return 1
}

assert_no_published_ports() {
  python3 - "$@" <<'PY'
import json
import subprocess
import sys

names = [
    "queen-califia-valkey",
    "queen-califia-api",
    "queen-califia-frontend",
    "queen-califia-caddy",
    "queen-califia-cloudflared",
]
if sys.argv[1:] == ["private"]:
    names.remove("queen-califia-cloudflared")
elif sys.argv[1:]:
    raise SystemExit("unknown port inspection scope")
for name in names:
    result = subprocess.run(["docker", "inspect", name], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"required container missing after activation: {name}")
    obj = json.loads(result.stdout)[0]
    ports = obj.get("NetworkSettings", {}).get("Ports") or {}
    published = {key: value for key, value in ports.items() if value}
    if published:
        raise SystemExit(f"{name} unexpectedly publishes host ports: {published}")
print("QC_EDGE_HOST_PORTS=NONE")
PY
}

assert_worker_held() {
  # Distinguish Docker failure from an absent worker; never infer absence on error.
  local ids info
  ids="$(docker ps -aq --filter name=^/queen-califia-worker$)" || return 1
  [[ -z "$ids" ]] && return 0
  [[ "$(wc -l <<<"$ids")" -eq 1 ]] || return 1
  info="$(docker inspect -f '{{.State.Status}} {{.HostConfig.RestartPolicy.Name}}' "$ids")" || return 1
  [[ "$info" == "exited no" || "$info" == "created no" ]]
}

assert_contained_probes() {
  docker exec -i queen-califia-api python - <<'PY'
import json
import urllib.request

for url, scope in (
    ("http://localhost:5000/healthz", "transport"),
    ("http://localhost:5000/readyz", "backend_only_transport"),
    ("http://caddy:8080/healthz", "transport"),
):
    with urllib.request.urlopen(url, timeout=5) as response:
        obj = json.load(response)
        if response.status != 200 or obj.get("scope") != scope or obj.get("product_qualified") is not False:
            raise SystemExit(f"contained backend probe failed: {url}")
        if scope == "backend_only_transport" and obj.get("ready") is not True:
            raise SystemExit("transport dependency readiness failed")
print("QC_EDGE_PRIVATE_HEALTH=PASS (transport only)")
PY
}

start_runtime() {
  require_runtime_contract
  signal_state STARTING "authorized runtime activation in progress"

  cd "$REPO_ROOT"
  local tunnel_running
  tunnel_running="$(docker ps -q --filter name=^/queen-califia-cloudflared$)" || return 17
  if [[ -n "$tunnel_running" ]]; then
    signal_state FAILED "existing public connector must be isolated before contained activation"
    return 17
  fi
  if ! assert_worker_held; then
    signal_state FAILED "unqualified worker running or restart policy active"
    return 17
  fi
  require_authorization_marker || return $?
  if ! compose up -d valkey api frontend caddy; then
    signal_state FAILED "docker compose activation failed"
    return 10
  fi

  if ! wait_container_health queen-califia-valkey 45 2; then
    docker logs --tail 100 queen-califia-valkey >&2 || true
    signal_state FAILED "Valkey did not become healthy"
    return 11
  fi

  if ! wait_container_health queen-califia-api 60 2; then
    docker logs --tail 100 queen-califia-api >&2 || true
    signal_state FAILED "API did not become healthy"
    return 12
  fi

  for name in queen-califia-frontend queen-califia-caddy; do
    if ! wait_container_health "$name" 45 2; then
      docker logs --tail 100 "$name" >&2 || true
      signal_state FAILED "$name did not become ready"
      return 13
    fi
  done

  if ! assert_contained_probes; then
    signal_state FAILED "private API/readiness/Caddy probes failed"
    return 14
  fi

  if ! assert_worker_held; then
    signal_state FAILED "unqualified worker not held"
    return 15
  fi

  if ! assert_no_published_ports private; then
    signal_state FAILED "private host-port isolation verification failed"
    return 16
  fi
  # Only expose ingress after the contained API responses and worker hold pass.
  require_authorization_marker || return $?
  if ! compose up -d --no-deps cloudflared || ! wait_container_health queen-califia-cloudflared 45 2; then
    compose stop cloudflared || true
    signal_state FAILED "connector did not become ready; stop requested"
    return 18
  fi

  if ! assert_no_published_ports || ! assert_worker_held; then
    compose stop cloudflared || true
    signal_state FAILED "host-port isolation or worker hold failed; connector stop requested"
    return 16
  fi

  signal_state BACKEND_ONLY_READY "transport probes passed; product capabilities held"
  echo "QUEEN_CALIFIA=BACKEND_ONLY_READY"
}

stop_runtime() {
  signal_state STOPPING "runtime stop requested"
  if [[ -f "$ENV_FILE" && -f "$COMPOSE_FILE" ]]; then
    cd "$REPO_ROOT"
    compose --profile qualified-worker stop cloudflared caddy frontend worker api valkey || {
      signal_state FAILED "runtime stop failed"
      return 20
    }
  fi
  signal_state STOPPED "runtime stopped"
  echo "QUEEN_CALIFIA=STOPPED"
}

status_runtime() {
  require_authorization_marker || return $?

  local name status
  for name in valkey api; do
    status="$(docker inspect -f '{{.State.Health.Status}}' "queen-califia-$name" 2>/dev/null || true)"
    [[ "$status" == "healthy" ]] || { signal_state DEGRADED "transport dependencies not healthy"; return 1; }
  done
  for name in frontend caddy cloudflared; do
    status="$(docker inspect -f '{{.State.Status}}' "queen-califia-$name" 2>/dev/null || true)"
    [[ "$status" == "running" ]] || { signal_state DEGRADED "transport dependency not running"; return 1; }
  done
  if assert_worker_held && assert_no_published_ports >/dev/null && assert_contained_probes >/dev/null; then
    signal_state BACKEND_ONLY_READY "container readiness only; product capabilities held"
    echo "QUEEN_CALIFIA=BACKEND_ONLY_READY"
    return 0
  fi
  signal_state DEGRADED "worker hold or port isolation could not be verified"
  return 1
}

case "$ACTION" in
  start|activate) start_runtime ;;
  stop) stop_runtime ;;
  restart)
    # A rejected activation must not stop an existing runtime.
    require_authorization_marker || exit $?
    stop_runtime
    start_runtime
    ;;
  status) status_runtime ;;
  *)
    echo "usage: activate-runtime.sh [start|stop|restart|status]" >&2
    exit 2
    ;;
esac
