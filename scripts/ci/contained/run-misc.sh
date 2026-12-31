#!/bin/bash
set -euo pipefail
# This is a hosted qualification harness, never a local operator command.
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
case "${1:-}" in research|managed) scope="$1";; *) exit 2;; esac
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
name="qc-contained-$scope-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
image="$(docker image inspect "qc-native-backend:$GITHUB_SHA" --format '{{.Id}}')"
docker create --name "$name" --network none --read-only --user 65532:65532             --cap-drop ALL --security-opt no-new-privileges --memory 5g --pids-limit 512             --tmpfs /tmp:rw,nosuid,nodev,exec,size=3g --env HOME=/tmp --env QC_CI_SOURCE_COMMIT="$GITHUB_SHA"             "$image" bash /qc-src/scripts/ci/run_contained_misc.sh "$scope" >/dev/null
docker inspect "$name" > "$RUNNER_TEMP/qc-full-inspect.json"
python - <<'PY'
import os,json
x=json.load(open(os.environ['RUNNER_TEMP']+'/qc-full-inspect.json'))[0];h=x['HostConfig']
assert h['NetworkMode']=='none' and h['ReadonlyRootfs'] and not h['Privileged']
assert x['Config']['User']=='65532:65532' and 'ALL' in h['CapDrop']
assert any(s.startswith('no-new-privileges') for s in h['SecurityOpt'])
assert not h.get('Binds') and not h.get('PortBindings') and not h.get('Devices')
assert all(m.get('Type')=='tmpfs' and m.get('Destination')=='/tmp' for m in x.get('Mounts',[]))
print('QC_CONTAINED_MISC_BOUNDARY=PASS')
PY
docker start -a "$name" | tee "$RUNNER_TEMP/qc-native-full.log"
test "$(docker inspect "$name" --format '{{.State.ExitCode}}')" = 0
grep -q '^QC_CONTAINED_MISC_PASS' "$RUNNER_TEMP/qc-native-full.log"
grep -q 'QC_NATIVE_TEST_GUARD_DENIED_COUNT=0' "$RUNNER_TEMP/qc-native-full.log"
cleanup
trap - EXIT
! docker container inspect "$name" >/dev/null 2>&1
echo 'QC_CONTAINED_MISC_CLEANUP=PASS'
