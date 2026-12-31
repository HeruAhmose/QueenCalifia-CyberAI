#!/bin/bash
set -euo pipefail
# This is a hosted qualification harness, never a local operator command.
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
name="qc-native-budget-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
valkey="$name-valkey"
app="$name-app"
cleanup() { docker rm -f "$app" "$valkey" >/dev/null 2>&1 || true; }
trap cleanup EXIT
image="$(docker image inspect "qc-native-backend:$GITHUB_SHA" --format '{{.Id}}')"
docker run --rm --network none --read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m --memory 256m --pids-limit 64 --env HOME=/tmp "$image" python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py
docker pull valkey/valkey:9.1.4-alpine3.24
service_image="$(docker image inspect valkey/valkey:9.1.4-alpine3.24 --format '{{.Id}}')"
uid="$(docker run --rm --network none --entrypoint id "$service_image" -u valkey)"
gid="$(docker run --rm --network none --entrypoint id "$service_image" -g valkey)"
volumes="$(docker image inspect "$service_image" --format '{{json .Config.Volumes}}')"
volume_args=()
mapfile -t volume_paths < <(python -c 'import json,sys; print("\n".join(sorted((json.loads(sys.argv[1]) or {}).keys())))' "$volumes")
for v in "${volume_paths[@]}"; do
  [ -z "$v" ] && continue
  [ "$v" = /data ] || { echo "unexpected volume" >&2; exit 2; }
  volume_args+=(--tmpfs "$v:rw,nosuid,nodev,size=32m,uid=$uid,gid=$gid")
done
docker create --name "$valkey" --network none --read-only --user "$uid:$gid" --cap-drop ALL --security-opt no-new-privileges --memory 256m --pids-limit 64 --tmpfs "/tmp:rw,nosuid,nodev,size=32m,uid=$uid,gid=$gid" "${volume_args[@]}" --entrypoint valkey-server "$service_image" --bind 127.0.0.1 --port 6379 --protected-mode yes --save "" --appendonly no --dir /tmp >/dev/null
docker inspect "$valkey" > "$RUNNER_TEMP/qc-valkey-inspect.json"
python - <<'PYTHON'
import json,os
x=json.load(open(os.environ['RUNNER_TEMP']+'/qc-valkey-inspect.json'))[0];h=x['HostConfig']
assert h['NetworkMode']=='none' and h['ReadonlyRootfs'] and not h['Privileged']
assert 'ALL' in h['CapDrop'] and any(s.startswith('no-new-privileges') for s in h['SecurityOpt'])
assert not h.get('Binds') and not h.get('PortBindings') and not h.get('Devices')
assert all(m.get('Type')=='tmpfs' for m in x.get('Mounts',[]))
print('QC_NATIVE_VALKEY_BOUNDARY=PASS')
PYTHON
docker start "$valkey"
ready=0
for _ in $(seq 1 30); do
  if [ "$(docker exec "$valkey" valkey-cli -h 127.0.0.1 ping)" = PONG ]; then ready=1; break; fi
  sleep 1
done
test "$ready" = 1
test "$(docker exec "$valkey" valkey-cli -h 127.0.0.1 -n 15 DBSIZE)" = 0
docker exec "$valkey" valkey-server --version
export QC_EXPECTED_VALKEY_ID="$(docker inspect "$valkey" --format '{{.Id}}')"
export QC_EXPECTED_VALKEY_NAME="$valkey"
docker create --name "$app" --network "container:$valkey" --read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=3g --memory 5g --pids-limit 512 --env HOME=/tmp "$image" bash /qc-src/scripts/ci/run_native_qualification_redis.sh >/dev/null
docker inspect "$app" > "$RUNNER_TEMP/qc-valkey-app-inspect.json"
python - <<'PYTHON'
import json,os
x=json.load(open(os.environ['RUNNER_TEMP']+'/qc-valkey-app-inspect.json'))[0];h=x['HostConfig']
assert h['NetworkMode'] in ('container:'+os.environ['QC_EXPECTED_VALKEY_ID'],'container:'+os.environ['QC_EXPECTED_VALKEY_NAME'])
assert h['ReadonlyRootfs'] and not h['Privileged'] and x['Config']['User']=='65532:65532'
assert 'ALL' in h['CapDrop'] and any(s.startswith('no-new-privileges') for s in h['SecurityOpt'])
assert not h.get('Binds') and not h.get('PortBindings') and not h.get('Devices')
assert all(m.get('Type')=='tmpfs' and m.get('Destination')=='/tmp' for m in x.get('Mounts',[]))
print('QC_NATIVE_VALKEY_APP_BOUNDARY=PASS')
PYTHON
docker start -a "$app" | tee "$RUNNER_TEMP/qc-native-budget.log"
test "$(docker inspect "$app" --format '{{.State.ExitCode}}')" = 0
grep -q 'QC_NATIVE_TEST_GUARD_DENIED_COUNT=0' "$RUNNER_TEMP/qc-native-budget.log"
grep -q '^QC_NATIVE_VALKEY_BUDGET=PASS' "$RUNNER_TEMP/qc-native-budget.log"
cleanup
trap - EXIT
! docker container inspect "$app" >/dev/null 2>&1
! docker container inspect "$valkey" >/dev/null 2>&1
echo 'QC_NATIVE_VALKEY_CLEANUP=PASS'
