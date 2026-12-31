#!/bin/bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
name="qc-contained-experience-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
image="$(docker image inspect "qc-native-browser:$GITHUB_SHA" --format '{{.Id}}')"
docker create --name "$name" --network none --read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges --memory 5g --pids-limit 512 --tmpfs /tmp:rw,nosuid,nodev,size=3g --env HOME=/tmp "$image" bash -euc 'python -I -B /qc-src/scripts/ci/check_native_isolation_canary.py; touch /tmp/qc-experience-ready; sleep 900' >/dev/null
docker inspect "$name" > "$RUNNER_TEMP/qc-experience-inspect.json"
python - <<'PY'
import json,os
x=json.load(open(os.environ['RUNNER_TEMP']+'/qc-experience-inspect.json'))[0];h=x['HostConfig']
assert h['NetworkMode']=='none' and h['ReadonlyRootfs'] and not h['Privileged']
assert x['Config']['User']=='65532:65532' and 'ALL' in h['CapDrop']
assert any(s.startswith('no-new-privileges') for s in h['SecurityOpt'])
assert not h.get('Binds') and not h.get('PortBindings') and not h.get('Devices')
assert all(m.get('Type')=='tmpfs' and m.get('Destination')=='/tmp' for m in x.get('Mounts',[]))
print('QC_CONTAINED_EXPERIENCE_BOUNDARY=PASS')
PY
docker start "$name"
ready=0
for i in $(seq 1 30); do
  if docker exec "$name" test -f /tmp/qc-experience-ready; then ready=1; break; fi
  sleep 1
done
test "$ready" = 1
docker logs "$name" | tee "$RUNNER_TEMP/qc-experience-isolation.log"
grep -q '^NATIVE_ISOLATION_CANARY=PASS ' "$RUNNER_TEMP/qc-experience-isolation.log"
docker exec "$name" bash /qc-src/scripts/ci/run_contained_experience.sh | tee "$RUNNER_TEMP/qc-contained-experience.log"
grep -q '^QC_CONTAINED_EXPERIENCE_PASS' "$RUNNER_TEMP/qc-contained-experience.log"
# docker cp cannot reliably see tmpfs-backed files. Stream the exact
# known artifacts while the contained fixture remains alive; no bind mounts.
docker exec "$name" cat /tmp/qc-experience/frontend/qc-experience-audit.json > frontend/qc-experience-audit.json
expected="$(docker exec "$name" sha256sum /tmp/qc-experience/frontend/qc-experience-audit.json | cut -d' ' -f1)"
test "$(sha256sum frontend/qc-experience-audit.json | cut -d' ' -f1)" = "$expected"
python -c 'import json; assert json.load(open("frontend/qc-experience-audit.json"))["failures"] == 0' 
mapfile -t paths < <(docker exec "$name" find /tmp/qc-experience/frontend -maxdepth 1 -type f -name 'qc-sovereign-*.png' -printf '%f\n')
test "${#paths[@]}" -gt 0
for path in "${paths[@]}"; do
  [[ "$path" =~ ^qc-sovereign-[A-Za-z0-9_-]+\.png$ ]]
  docker exec "$name" cat "/tmp/qc-experience/frontend/$path" > "frontend/$path"
  expected="$(docker exec "$name" sha256sum "/tmp/qc-experience/frontend/$path" | cut -d' ' -f1)"
  test "$(sha256sum "frontend/$path" | cut -d' ' -f1)" = "$expected"
  python -c 'import sys; assert open(sys.argv[1],"rb").read(8)==b"\x89PNG\r\n\x1a\n"' "frontend/$path"
done
cleanup
trap - EXIT
! docker container inspect "$name" >/dev/null 2>&1
echo QC_CONTAINED_EXPERIENCE_CLEANUP=PASS
