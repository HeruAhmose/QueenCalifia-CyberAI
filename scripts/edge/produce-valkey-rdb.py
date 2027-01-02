#!/usr/bin/env python3
"""Review-only native Valkey RDB producer. Wrap with encrypt-backup-pq.py.

Uses a disposable client in the source container network namespace, existing
mTLS health credentials mounted individually read-only, bounded tmpfs, and
native valkey-check-rdb. No source SET, CONFIG SET, SAVE, stop or restart.
Replication snapshot acquisition can cause background work on the source.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import uuid
sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup_resource_policy as resources

spec = importlib.util.spec_from_file_location(
    "logical_producer", Path(__file__).with_name("produce-postgres-logical.py"))
logical = importlib.util.module_from_spec(spec)
spec.loader.exec_module(logical)
require = logical.require
SOURCE = "queen-califia-valkey"
PKI = Path("/srv/queen-califia/pki/valkey")
LABEL = "org.queen-califia.rdb-candidate"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
TLS = ["--tls", "--cacert", "/run/valkey-pki/ca.crt", "--cert",
       "/run/valkey-pki/health.crt", "--key", "/run/valkey-pki/health.key",
       "-h", "127.0.0.1", "-p", "6379"]
CLIENT_SCRIPT = """
set -eu
umask 077
valkey-cli --tls --cacert /run/valkey-pki/ca.crt \
  --cert /run/valkey-pki/health.crt --key /run/valkey-pki/health.key \
  -h 127.0.0.1 -p 6379 --rdb /scratch/snapshot.rdb >/scratch/capture.log 2>&1
test -s /scratch/snapshot.rdb
valkey-check-rdb /scratch/snapshot.rdb >/scratch/check.log 2>&1
test "$(head -c 5 /scratch/snapshot.rdb)" = REDIS
cat /scratch/snapshot.rdb
"""


def query(*args):
    return subprocess.check_output(logical.DOCKER + list(args), env=ENV,
                                   text=True, stderr=subprocess.DEVNULL, timeout=20).strip()


def fingerprint(image):
    raw = query("inspect", "--type", "container", "--format",
                "{{.Id}}|{{.Image}}|{{.State.Running}}|{{.State.StartedAt}}|{{.RestartCount}}|{{.State.Health.Status}}",
                SOURCE)
    fields = raw.split("|")
    require(len(fields) == 6 and re.fullmatch(r"[0-9a-f]{64}", fields[0])
            and fields[1] == image and fields[2] == "true" and fields[5] == "healthy",
            "source identity or health mismatch")
    run = query("exec", fields[0], "valkey-cli", "--raw", *TLS, "INFO", "server")
    ids = re.findall(r"^run_id:([0-9a-f]{40})\r?$", run, re.M)
    require(len(ids) == 1, "source run identity unavailable")
    return raw, ids[0], fields[0]


def candidate_command(source_id, image, name, token, max_mib):
    require(re.fullmatch(r"[0-9a-f]{64}", source_id) is not None, "invalid source ID")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image) is not None, "pinned image required")
    require(8 <= max_mib <= 512, "scratch limit outside policy")
    args = logical.DOCKER + ["run", "--rm", "--pull", "never", "--name", name,
        "--label", LABEL + "=" + token, "--network", "container:" + source_id,
        *resources.docker_limits(max(256, max_mib + 128)),
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", "10001:10001", "--tmpfs",
        f"/scratch:rw,noexec,nosuid,nodev,size={max_mib}m,uid=10001,gid=10001,mode=0700"]
    for filename in ("ca.crt", "health.crt", "health.key"):
        args += ["--mount", f"type=bind,src={PKI / filename},dst=/run/valkey-pki/{filename},readonly"]
    return args + ["--entrypoint", "/bin/sh", image, "-c", CLIENT_SCRIPT]


def cleanup(name, token):
    result = subprocess.run(logical.DOCKER + ["inspect", "--type", "container",
        "--format", '{{.Id}}|{{index .Config.Labels "' + LABEL + '"}}', name],
        capture_output=True, text=True, env=ENV, timeout=15)
    if result.returncode:
        require(not query("ps", "-a", "--filter", "name=^/" + name + "$",
                          "--format", "{{.Names}}"), "candidate absence unverified")
        return
    fields = result.stdout.strip().split("|")
    require(len(fields) == 2 and re.fullmatch(r"[0-9a-f]{64}", fields[0])
            and fields[1] == token, "candidate ownership mismatch")
    subprocess.run(logical.DOCKER + ["rm", "-f", fields[0]], check=True, env=ENV,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)


def capture(image, max_mib):
    require(os.geteuid() != 0, "unprivileged producer required")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image) is not None, "pinned image required")
    resources.protect_process()
    require(8 <= max_mib <= 512, "scratch limit outside policy")
    resources.guard(resources.GIB + max_mib * resources.MIB)
    logical.marker_closed()
    require(query("image", "inspect", "--format", "{{.Id}}", image) == image,
            "pinned local image unavailable")
    before = fingerprint(image)
    source_memory = query("exec", before[2], "valkey-cli", "--raw", *TLS, "INFO", "memory")
    used = re.findall(r"^used_memory:(\d+)\r?$", source_memory, re.M)
    require(len(used) == 1 and int(used[0]) <= 128 * resources.MIB,
            "initial source memory budget exceeded")
    resources.guard(resources.GIB + 2 * int(used[0]) + max_mib * resources.MIB)
    persistence = query("exec", before[2], "valkey-cli", "--raw", *TLS, "INFO", "persistence")
    for field in ("loading", "rdb_bgsave_in_progress", "aof_rewrite_in_progress"):
        require(re.findall(r"^" + field + r":(\d+)\r?$", persistence, re.M) == ["0"],
                "source persistence busy")
    # Confirm source mounts the same PKI at the expected read-only destination.
    mounts = query("inspect", "--format",
                   '{{range .Mounts}}{{if eq .Destination "/run/valkey-pki"}}{{.Source}}|{{.RW}}{{end}}{{end}}',
                   before[2])
    require(mounts == str(PKI) + "|false", "source PKI mount mismatch")
    for filename in ("ca.crt", "health.crt", "health.key"):
        subprocess.run(["/usr/bin/sudo", "-n", "/bin/sh", "-c",
                        'test -f "$1" && test ! -L "$1"', "qc-pki", str(PKI / filename)],
                       check=True, env=ENV, timeout=10)
    token = uuid.uuid4().hex
    name = "qc-rdb-candidate-" + token
    cmd = candidate_command(before[2], image, name, token, max_mib)
    child = None
    try:
        child = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
        first = child.stdout.read(5)
        require(first == b"REDIS", "native RDB signature missing")
        sys.stdout.buffer.write(first)
        count = len(first)
        for block in iter(lambda: child.stdout.read(1024 * 1024), b""):
            count += len(block)
            require(count <= max_mib * 1024 * 1024, "RDB exceeds scratch policy")
            sys.stdout.buffer.write(block)
        require(child.wait(timeout=30) == 0 and count > 5, "native capture or check failed")
        sys.stdout.buffer.flush()
    finally:
        if child is not None:
            child.stdout.close()
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=10)
        cleanup(name, token)
    resources.guard()
    require(fingerprint(image) == before, "source runtime identity changed")
    logical.marker_closed()
    print("QC_VALKEY_NATIVE_RDB_PRODUCER=PASS", file=sys.stderr)


def interrupt(signum, frame):
    raise logical.PolicyError("RDB capture interrupted")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--image-id", required=True)
    p.add_argument("--max-mib", type=int, default=64)
    args = p.parse_args()
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
        signal.signal(sig, interrupt)
    signal.alarm(300)
    try:
        capture(args.image_id, args.max_mib)
    except Exception:
        p.exit(2, "QC_VALKEY_NATIVE_RDB_STOP=source or capture policy failure\n")
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    main()
