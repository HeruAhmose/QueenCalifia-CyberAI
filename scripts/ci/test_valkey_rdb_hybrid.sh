#!/usr/bin/env bash
# Disposable GitHub-hosted runner only; never run against an operator host.
set -euo pipefail
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${GITHUB_ACTIONS:-}" = true
test -n "${QC_TEST_DIR:-}"
test ! -e /srv/queen-califia
test -z "$(docker ps -a --filter 'name=^/queen-califia-valkey$' --format '{{.Names}}')"
test -z "$(docker ps -a --filter 'name=^/qc-valkey-ci-restore$' --format '{{.Names}}')"
umask 077
work="$QC_TEST_DIR"
image=valkey/valkey:9.1.4-alpine3.24
source_id=
restore_id=
cleanup() {
  if [[ -n "$restore_id" ]]; then docker rm -f "$restore_id" >/dev/null; fi
  if [[ -n "$source_id" ]]; then docker rm -f "$source_id" >/dev/null; fi
}
trap cleanup EXIT
sudo install -d -m 0755 /srv/queen-califia/app/cutover
sudo bash scripts/edge/generate-valkey-mtls.sh
docker pull "$image"
pinned="$(docker image inspect --format '{{.Id}}' "$image")"
source_id="$(docker run --rm -d --name queen-califia-valkey --network none \
  --user 10001:10001 --tmpfs /data:rw,nosuid,nodev,uid=10001,gid=10001,mode=0700 \
  --mount "type=bind,src=$PWD/deploy/edge/valkey.conf,dst=/etc/valkey/valkey.conf,readonly" \
  --mount type=bind,src=/srv/queen-califia/pki/valkey,dst=/run/valkey-pki,readonly \
  --health-cmd 'valkey-cli --tls --cacert /run/valkey-pki/ca.crt --cert /run/valkey-pki/health.crt --key /run/valkey-pki/health.key -h 127.0.0.1 -p 6379 ping | grep -qx PONG' \
  --health-interval 1s --health-timeout 3s --health-retries 20 \
  --entrypoint valkey-server "$pinned" /etc/valkey/valkey.conf)"
for _ in $(seq 1 30); do
  [[ "$(docker inspect -f '{{.State.Health.Status}}' "$source_id")" != healthy ]] || break
  sleep 1
done
test "$(docker inspect -f '{{.State.Health.Status}}' "$source_id")" = healthy
cli() {
  docker exec "$source_id" valkey-cli --raw --tls --cacert /run/valkey-pki/ca.crt \
    --cert /run/valkey-pki/health.crt --key /run/valkey-pki/health.key -h 127.0.0.1 -p 6379 "$@"
}
test "$(cli SET qc:synthetic:rdb verified)" = OK
test "$(cli DBSIZE)" = 1
adapter=scripts/edge/encrypt-backup-pq.py
producer="$PWD/scripts/edge/produce-valkey-rdb.py"
# This standard-library-only producer does not need the hosted toolcache.
# Use the distro interpreter for both processes; do not relax executable trust.
# Drop the setup-python loader path for this isolated system-Python invocation.
producer_python=/usr/bin/python3
env -u LD_LIBRARY_PATH "$producer_python" "$adapter" --output "$work/valkey.age" -- "$producer_python" "$producer" --image-id "$pinned"
AGE_PQC_REQUIRED=YES /opt/queen-califia-tools/age-v1.4.0/age -d -i "$work/identity.txt" "$work/valkey.age" > "$work/valkey-ci.rdb"
test "$(head -c 5 "$work/valkey-ci.rdb")" = REDIS
sudo install -d -m 0750 -o 10001 -g 10001 "$work/valkey-restore"
sudo install -m 0400 -o 10001 -g 10001 "$work/valkey-ci.rdb" "$work/valkey-restore/dump.rdb"
restore_id="$(docker run --rm -d --name qc-valkey-ci-restore --network none \
  --user 10001:10001 --mount "type=bind,src=$work/valkey-restore,dst=/data" \
  --entrypoint valkey-server "$pinned" --dir /data --dbfilename dump.rdb --appendonly no --save '')"
for _ in $(seq 1 20); do
  if [[ "$(docker exec "$restore_id" valkey-cli --raw PING 2>/dev/null || true)" == PONG ]]; then break; fi
  sleep 1
done
test "$(docker exec "$restore_id" valkey-cli --raw GET qc:synthetic:rdb)" = verified
test "$(docker exec "$restore_id" valkey-cli --raw DBSIZE)" = 1
test "$(cli GET qc:synthetic:rdb)" = verified
test "$(cli DBSIZE)" = 1
if env -u LD_LIBRARY_PATH "$producer_python" "$adapter" --output "$work/valkey-bad.age" -- "$producer_python" "$producer" --image-id "sha256:$(printf '%064d' 0)"; then exit 1; fi
test ! -e "$work/valkey-bad.age"
test -z "$(docker ps -a --filter 'label=org.queen-califia.rdb-candidate' --format '{{.Names}}')"
sudo rm -f "$work/valkey-restore/dump.rdb"
sudo rmdir "$work/valkey-restore"
echo QC_VALKEY_HYBRID_RDB_RESTORE_CONTRACT=PASS
