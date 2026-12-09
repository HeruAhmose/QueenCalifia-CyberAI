#!/usr/bin/env python3
"""Review-only encrypted-bundle producer: exported PostgreSQL snapshot + manifest.

Use only through encrypt-backup-pq.py, which rejects a nonzero producer exit.
Stdout is a streaming ZIP, NOT a standalone pg_restore dump. The ZIP contains
database.dump, public-manifest.json and capture.json; no persistent plaintext
bundle is created by this producer. No application or production activation.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import uuid
import zipfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
import backup_resource_policy as resources

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import postgres_database_manifest as manifest

spec = importlib.util.spec_from_file_location(
    "logical_producer", Path(__file__).with_name("produce-postgres-logical.py"))
logical = importlib.util.module_from_spec(spec)
spec.loader.exec_module(logical)
require = logical.require
TIMEOUT = 900
LABEL = "org.queen-califia.snapshot-candidate"


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":")) + "\n").encode("utf-8")


def copy_dump(source, destination):
    digest = hashlib.sha256()
    count = 0
    first = source.read(5)
    require(first == b"PGDMP", "custom dump signature missing")
    for block in (first,):
        destination.write(block)
        digest.update(block)
        count += len(block)
    for block in iter(lambda: source.read(1024 * 1024), b""):
        destination.write(block)
        digest.update(block)
        count += len(block)
    require(count > 5, "empty custom dump")
    return {"sha256": digest.hexdigest(), "bytes": count}


def bundle_snapshot(conn, write_dump, output):
    """Keep exporter open through capture; caller owns connection lifetime."""
    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
    snapshot = conn.execute("SELECT pg_export_snapshot()").fetchone()[0]
    require(re.fullmatch(r"[0-9A-Fa-f-]+", snapshot) is not None,
            "invalid exported snapshot identifier")
    source = manifest.build_manifest_on_connection(conn)
    manifest._validate_manifest_shape(source)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED,
                         allowZip64=True) as archive:
        with archive.open("database.dump", "w", force_zip64=True) as member:
            dump = write_dump(snapshot, member)
        require(manifest._sequences(conn) == source["sequences"],
                "public sequence observations changed")
        raw = json_bytes(source)
        proof = {
            "schema": "queen-califia-postgres-snapshot-bundle-v1",
            "dump": dump,
            "public_manifest_sha256": source["database_sha256"],
            "public_manifest_file_sha256": hashlib.sha256(raw).hexdigest(),
            "exported_snapshot_used": True,
            "public_sequence_observations_equal": True,
            "sequence_values_mvcc": False,
            "public_tables": len(source["tables"]),
            "public_sequences": len(source["sequences"]),
            "public_rows": sum(x["rows"] for x in source["tables"].values()),
            "isolated_restore_verified": False,
            "cluster_recovery_verified": False,
            "scope": "single database logical dump; manifest covers public ordinary tables and sequences",
        }
        archive.writestr("public-manifest.json", raw)
        archive.writestr("capture.json", json_bytes(proof))
    return proof


def clean_env():
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def docker_remove_candidate(name, token):
    # Never remove a running service or a container with a different label.
    inspect = subprocess.run(logical.DOCKER + ["inspect", "--type", "container",
        "--format", '{{.Id}}|{{index .Config.Labels "' + LABEL + '"}}', name],
        capture_output=True, text=True, env=clean_env(), timeout=15)
    if inspect.returncode != 0:
        # A named --rm container normally disappears on completion. Distinguish
        # absence from a daemon or sudo error by querying the container list.
        listed = subprocess.check_output(logical.DOCKER + ["ps", "-a",
            "--filter", "name=^/" + name + "$", "--format", "{{.Names}}"],
            text=True, env=clean_env(), stderr=subprocess.DEVNULL, timeout=15)
        require(not listed.strip(), "candidate container cleanup unverified")
        return
    fields = inspect.stdout.strip().split("|")
    require(len(fields) == 2 and re.fullmatch(r"[0-9a-f]{64}", fields[0])
            and fields[1] == token, "candidate container ownership mismatch")
    subprocess.run(logical.DOCKER + ["rm", "-f", fields[0]], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   env=clean_env(), timeout=30)


def docker_dump(params, image, password_file, scratch, snapshot, output):
    token = uuid.uuid4().hex
    name = "qc-pg-snapshot-" + token
    cmd = logical.build_command(params, image, password_file, os.getuid(), os.getgid())
    pos = cmd.index("run") + 1
    cmd[pos:pos] = ["--name", name, "--label", LABEL + "=" + token]
    cmd.append("--snapshot=" + snapshot)
    # The password is not in argv or environment. stderr stays private in tmpfs.
    child = None
    try:
        with tempfile.TemporaryFile(dir=scratch) as diagnostics:
            child = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=diagnostics,
                                     env=clean_env())
            proof = copy_dump(child.stdout, output)
            require(child.wait(timeout=30) == 0, "logical dump failed")
            require(os.fstat(diagnostics.fileno()).st_size == 0,
                    "logical dump diagnostics require private review")
            return proof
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
        docker_remove_candidate(name, token)


def produce(env_file, image):
    import psycopg
    require(os.geteuid() != 0, "unprivileged producer required")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "pinned image ID required")
    require(not any(k.startswith("PG") for k in os.environ),
            "inherited libpq environment forbidden")
    resources.protect_process()
    resources.scratch_guard(1024 * 1024)
    params = logical.load_params(env_file)
    logical.marker_closed()
    require(logical.CA.is_file(), "host CA bundle missing")
    mount = subprocess.check_output(["/usr/bin/findmnt", "-n", "-o", "FSTYPE",
        "--target", "/dev/shm"], text=True, timeout=10)
    require(mount.strip() == "tmpfs", "tmpfs password storage required")
    local = subprocess.check_output(logical.DOCKER + ["image", "inspect",
        "--format", "{{.Id}}", image], text=True, env=clean_env(), timeout=15)
    require(local.strip() == image, "pinned local image not available")
    host, user, db, password = params
    with tempfile.TemporaryDirectory(prefix="qc-pg-snapshot-", dir="/dev/shm") as tmp:
        path = Path(tmp) / "pgpass"
        with path.open("x", encoding="utf-8") as stream:
            stream.write(logical.pgpass(params))
        path.chmod(0o600)
        with psycopg.connect(host=host, port=5432, user=user, dbname=db,
                passfile=str(path), sslmode="verify-full", sslrootcert=str(logical.CA),
                channel_binding="require", connect_timeout=30, gssencmode="disable",
                sslnegotiation="postgres", sslsni="1",
                options="-c default_transaction_read_only=on -c statement_timeout=300000") as conn:
            require(conn.pgconn.ssl_in_use, "client TLS not active")
            def dump(snapshot, member):
                return docker_dump(params, image, path, tmp, snapshot, member)
            bundle_snapshot(conn, dump, sys.stdout.buffer)
            sys.stdout.buffer.flush()
            conn.rollback()
    resources.guard()
    logical.marker_closed()
    print("QC_PG_SNAPSHOT_BUNDLE_PRODUCER=PASS", file=sys.stderr)


def interrupt(signum, frame):
    raise logical.PolicyError("capture interrupted or timed out")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--client-image-id", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    for sig in (signal.SIGALRM, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupt)
    signal.alarm(TIMEOUT)
    try:
        produce(args.env_file, args.client_image_id)
    except Exception:
        # Never expose psycopg details, connection parameters, or raw manifest.
        parser.exit(2, "QC_PG_SNAPSHOT_BUNDLE_STOP=capture or policy failure\n")
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    main()
