#!/usr/bin/env bash
set -euo pipefail

ROOT="${QC_EDGE_STATE_ROOT:-/srv/queen-califia}"
REPO="${QC_EDGE_REPO_ROOT:-/opt/queen-califia}"
ENV_FILE="${QC_EDGE_ENV_FILE:-${REPO}/.env.edge}"
COMPOSE_FILE="${QC_EDGE_COMPOSE_FILE:-${REPO}/deploy/edge/docker-compose.edge.yml}"
GATE="$ROOT/app/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED"

# Recovery is allowed only for a runtime that was explicitly authorized already.
# This watchdog never creates, edits, or repairs the authorization marker.
marker_authorized() { python3 "$REPO/scripts/edge/check-runtime-marker.py" --authorized "$GATE"; }
if ! marker_authorized; then
  echo "Sovereign Edge watchdog: authorization gate closed; no runtime recovery attempted"
  exit 0
fi
[[ -f "$ENV_FILE" ]] || { echo "Sovereign Edge watchdog: missing $ENV_FILE" >&2; exit 2; }

compose=(docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE")

# An old worker container with a restart policy is a mixed-version hazard.
# Do not quietly recover the backend when its nonexecution cannot be verified.
worker_held() {
  local ids info
  ids="$(docker ps -aq --filter name=^/queen-califia-worker$)" || return 3
  if [[ -n "$ids" ]]; then
    [[ "$(wc -l <<<"$ids")" -eq 1 ]] || return 3
    info="$(docker inspect -f '{{.State.Status}} {{.HostConfig.RestartPolicy.Name}}' "$ids")" || return 3
    if [[ "$info" != "exited no" && "$info" != "created no" ]]; then
      echo "Sovereign Edge watchdog: unqualified worker not held; recovery refused" >&2
      return 3
    fi
  fi
  return 0
}
worker_held || exit 3


health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' queen-califia-valkey 2>/dev/null || true)"
if [[ "$health" != "healthy" ]]; then
  echo "Sovereign Edge watchdog: recovering Valkey"
  marker_authorized || exit 78
  "${compose[@]}" up -d valkey
fi

health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' queen-califia-api 2>/dev/null || true)"
if [[ "$health" != "healthy" ]]; then
  echo "Sovereign Edge watchdog: recovering API"
  marker_authorized || exit 78
  "${compose[@]}" up -d api
fi

# Old healthy deployments can lack this profile. Do not recover ingress unless
# both private endpoint receipts attest backend-only transport mode.
docker exec -i queen-califia-api python - <<'PYPROBE' || exit 3
import json
import urllib.request
for path, scope in (("healthz", "transport"), ("readyz", "backend_only_transport")):
    with urllib.request.urlopen("http://localhost:5000/" + path, timeout=5) as response:
        obj = json.load(response)
        if response.status != 200 or obj.get("scope") != scope or obj.get("product_qualified") is not False:
            raise SystemExit("contained backend receipt required")
        if scope == "backend_only_transport" and obj.get("ready") is not True:
            raise SystemExit("contained backend dependency readiness required")
PYPROBE

for service in frontend caddy; do
  container="queen-califia-${service}"
  running="$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null || true)"
  if [[ "$running" != "true" ]]; then
    echo "Sovereign Edge watchdog: recovering $service"
    marker_authorized || exit 78
    "${compose[@]}" up -d "$service"
  fi
done

# Do not start the tunnel from a merely healthy API or unverified Caddy.
# Recheck the same three private scope receipts as the activation path.
marker_authorized || exit 78
docker exec -i queen-califia-api python - <<'PYPROBE' || exit 3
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
            raise SystemExit("contained backend receipt required")
        if scope == "backend_only_transport" and obj.get("ready") is not True:
            raise SystemExit("contained backend dependency readiness required")
PYPROBE

no_published_ports() {
  python3 - "$@" <<'PYPORTS'
import json, subprocess, sys
names = ["queen-califia-valkey", "queen-califia-api", "queen-califia-frontend", "queen-califia-caddy"]
if sys.argv[1:] == ["connector"]:
    names.append("queen-califia-cloudflared")
elif sys.argv[1:]:
    raise SystemExit("unknown port inspection scope")
for name in names:
    result = subprocess.run(["docker", "inspect", name], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("required contained service missing")
    ports = json.loads(result.stdout)[0].get("NetworkSettings", {}).get("Ports") or {}
    if any(ports.values()):
        raise SystemExit("contained host-port isolation failed")
PYPORTS
}

no_published_ports || exit 3
worker_held || exit 3
marker_authorized || exit 78
running="$(docker inspect -f '{{.State.Running}}' queen-califia-cloudflared 2>/dev/null || true)"
if [[ "$running" != "true" ]]; then
  echo "Sovereign Edge watchdog: recovering cloudflared after private transport proofs"
  marker_authorized || exit 78
  if ! "${compose[@]}" up -d --no-deps cloudflared; then
    "${compose[@]}" stop cloudflared || true
    exit 3
  fi
fi
if ! no_published_ports connector || ! worker_held; then
  "${compose[@]}" stop cloudflared || true
  exit 3
fi
