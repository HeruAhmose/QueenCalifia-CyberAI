#!/bin/bash
set -euo pipefail
# This is a hosted qualification harness, never a local operator command.
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
export SCOPE=pg16
prefix="qc-native-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-$SCOPE"
pg="$prefix-pg"
app="$prefix-app"
cleanup() {
  docker rm -f "$app" >/dev/null 2>&1 || true
  docker rm -f "$pg" >/dev/null 2>&1 || true
}
trap cleanup EXIT
image="$(docker image inspect "qc-native-backend:$GITHUB_SHA" --format '{{.Id}}')"
# Prove app image itself has the same boundary before starting native services.
docker run --rm --network none --read-only --user 65532:65532 --cap-drop ALL             --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m             --pids-limit 64 --memory 256m --env HOME=/tmp "$image"             python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py
network=none
if [ "$SCOPE" != scanner ]; then
  major=16
  if [ "$SCOPE" = pg18 ]; then major=18; fi
  docker pull "postgres:$major-alpine"
  pg_image="$(docker image inspect "postgres:$major-alpine" --format '{{.Id}}')"
  pg_uid="$(docker run --rm --network none --entrypoint id "$pg_image" -u postgres)"
  pg_gid="$(docker run --rm --network none --entrypoint id "$pg_image" -g postgres)"
  # Official image declares version-specific data volumes. Mask only
  # those explicit paths with tmpfs; the actual cluster uses fresh /tmp.
  volumes="$(docker image inspect "$pg_image" --format '{{json .Config.Volumes}}')"
  echo "PG_IMAGE_DECLARED_VOLUMES=$volumes"
  mapfile -t volume_paths < <(python -c 'import json,sys; print("\n".join(sorted((json.loads(sys.argv[1]) or {}).keys())))' "$volumes")
  volume_args=()
  for v in "${volume_paths[@]}"; do
    if [ -z "$v" ]; then continue; fi
    case "$v" in /var/lib/postgresql|/var/lib/postgresql/data) ;;
      *) echo "unexpected postgres image volume" >&2; exit 2;; esac
    volume_args+=(--tmpfs "$v:rw,nosuid,nodev,size=32m,uid=$pg_uid,gid=$pg_gid")
  done
  docker create --name "$pg" --network none --read-only --user "$pg_uid:$pg_gid"               --cap-drop ALL --security-opt no-new-privileges --memory 1g --pids-limit 128               --tmpfs "/tmp:rw,nosuid,nodev,size=1g,uid=$pg_uid,gid=$pg_gid"               --tmpfs "/var/run/postgresql:rw,nosuid,nodev,size=32m,uid=$pg_uid,gid=$pg_gid"               "${volume_args[@]}" --env PGDATA=/tmp/qc-fixture-data               --env POSTGRES_USER=queen --env POSTGRES_PASSWORD=queen-ci --env POSTGRES_DB=queen_ci               "$pg_image" postgres -c listen_addresses=127.0.0.1 >/dev/null
  docker inspect "$pg" > "$RUNNER_TEMP/qc-pg-inspect.json"
  python - <<'PY'
import os,json
x=json.load(open(os.environ['RUNNER_TEMP']+'/qc-pg-inspect.json'))[0];h=x['HostConfig']
assert h['NetworkMode']=='none' and h['ReadonlyRootfs'] and not h['Privileged']
assert 'ALL' in h['CapDrop'] and not h.get('Binds') and not h.get('PortBindings')
print('QC_NATIVE_PG_SANITIZED_MOUNTS',[(m.get('Type'),m.get('Destination')) for m in x.get('Mounts',[])])
assert all(m.get('Type')=='tmpfs' for m in x.get('Mounts',[]))
print('QC_NATIVE_PG_CONTAINER_BOUNDARY=PASS')
PY
  docker start "$pg"
  ready=0
  for i in $(seq 1 30); do
    if docker exec "$pg" pg_isready -h 127.0.0.1 -U queen -d queen_ci; then ready=1; break; fi
    sleep 1
  done
  test "$ready" = 1
  fixture_receipt="$(docker exec -e PGPASSWORD=queen-ci "$pg" psql -h 127.0.0.1 -U queen -d queen_ci -Atc "select current_database(), current_setting('server_version_num'), count(*) from pg_tables where schemaname='public';")"
  echo "QC_NATIVE_FRESH_PG_RECEIPT=$fixture_receipt"
  IFS='|' read -r db ver count <<< "$fixture_receipt"
  test "$db" = queen_ci
  test "$count" = 0
  test "$((ver / 10000))" = "$major"
  docker inspect "$pg" --format 'QC_NATIVE_PG_INSTANCE={{.Id}} IMAGE={{.Image}}'
  export QC_EXPECTED_PG_ID="$(docker inspect "$pg" --format '{{.Id}}')"
  export QC_EXPECTED_PG_NAME="$pg"
  network="container:$pg"
fi
docker create --name "$app" --network "$network" --read-only \
  --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,nosuid,nodev,size=3g --memory 5g --pids-limit 512 \
  --env HOME=/tmp --env PYTHONDONTWRITEBYTECODE=1 \
  "$image" bash -euc 'python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py; mkdir -p /tmp/qc-run; cp -a --no-preserve=ownership /qc-src/. /tmp/qc-run/; touch /tmp/qc-backup-ready; sleep 600' >/dev/null
docker inspect "$app" > "$RUNNER_TEMP/qc-app-inspect.json"
python - <<'PYTHON'
import os,json
x=json.load(open(os.environ['RUNNER_TEMP']+'/qc-app-inspect.json'))[0];h=x['HostConfig']
assert h['NetworkMode'] in ('container:'+os.environ['QC_EXPECTED_PG_ID'],'container:'+os.environ['QC_EXPECTED_PG_NAME'])
assert h['ReadonlyRootfs'] and not h['Privileged'] and x['Config']['User']=='65532:65532'
assert 'ALL' in h['CapDrop'] and any(s.startswith('no-new-privileges') for s in h['SecurityOpt'])
assert not h.get('Binds') and not h.get('PortBindings') and not h.get('Devices')
assert all(m.get('Type')=='tmpfs' and m.get('Destination')=='/tmp' for m in x.get('Mounts',[]))
print('QC_NATIVE_BACKUP_APP_BOUNDARY=PASS')
PYTHON
docker start "$app"
ready=0
for i in $(seq 1 60); do
  if docker exec "$app" test -f /tmp/qc-backup-ready; then ready=1; break; fi
  sleep 1
done
test "$ready" = 1
docker logs "$app" | tee "$RUNNER_TEMP/qc-backup-canary.log"
grep -q '^NATIVE_ISOLATION_CANARY=PASS ' "$RUNNER_TEMP/qc-backup-canary.log"
docker exec -e PGPASSWORD=queen-ci "$pg" createdb -h 127.0.0.1 -U queen queen_backup_ci
docker exec -e PGPASSWORD=queen-ci "$pg" createdb -h 127.0.0.1 -U queen queen_restore_ci
docker exec -w /tmp/qc-run "$app" python scripts/ci/run_native_qualification_backup.py seed
docker exec -e PGPASSWORD=queen-ci "$pg" pg_dump -h 127.0.0.1 -U queen --dbname=queen_backup_ci --format=custom --no-owner --no-privileges --file=/tmp/qc-runtime-state.dump
docker exec "$pg" test -s /tmp/qc-runtime-state.dump
docker exec "$pg" sha256sum /tmp/qc-runtime-state.dump
docker exec "$pg" wc -c /tmp/qc-runtime-state.dump
docker exec -e PGPASSWORD=queen-ci "$pg" pg_restore --exit-on-error -h 127.0.0.1 -U queen --dbname=queen_restore_ci --no-owner --no-privileges /tmp/qc-runtime-state.dump
docker exec -w /tmp/qc-run "$app" python scripts/ci/run_native_qualification_backup.py verify
cleanup
trap - EXIT
! docker container inspect "$app" >/dev/null 2>&1
! docker container inspect "$pg" >/dev/null 2>&1
echo 'QC_NATIVE_BACKUP_CLEANUP=PASS'
