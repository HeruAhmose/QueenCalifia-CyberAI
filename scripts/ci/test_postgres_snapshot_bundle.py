"""Real disposable PostgreSQL integration test; no external database access."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

import psycopg
from pq_ci_scope import runner_scope, check_container, read_disposable_identity

PATH = Path(__file__).resolve().parents[1] / "edge/produce-postgres-snapshot.py"
SPEC = importlib.util.spec_from_file_location("snapshot_producer", PATH)
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
with runner_scope(os.environ) as (NAME, PORT, fixture_fd, RUN_ID):
    observed = subprocess.check_output(["docker", "inspect", "--type=container", NAME],
                                       timeout=15, text=True)
    CONTAINER_ID = check_container(json.loads(observed), NAME, PORT, RUN_ID)
    CI_IDENTITY = read_disposable_identity(fixture_fd)


def connect(db="postgres", autocommit=False):
    return psycopg.connect(host="127.0.0.1", port=PORT, dbname=db, user="postgres",
                           password="qc-ci-disposable-only", connect_timeout=3,
                           sslmode="disable", autocommit=autocommit, options=M.logical.CANONICAL_OPTIONS)


def docker(*args, **kwargs):
    return subprocess.run(["docker", "exec", "-i", CONTAINER_ID, *args],
                          check=True, timeout=45, **kwargs)


class NonSeekable:
    def __init__(self):
        self.buffer = io.BytesIO()

    def write(self, value):
        return self.buffer.write(value)

    def flush(self):
        pass


def dump(snapshot, member):
    if not re.fullmatch(r"[0-9A-Fa-f-]+", snapshot):
        raise RuntimeError("invalid exported snapshot token")
    result = docker("pg_dump", "-U", "postgres", "-d", "postgres",
                    "--format=custom", "--no-owner", "--no-acl",
                    "--snapshot=" + snapshot, capture_output=True)
    if result.stderr:
        raise RuntimeError("synthetic dump diagnostics")
    return M.copy_dump(io.BytesIO(result.stdout), member)


class RealSnapshotContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for _ in range(30):
            try:
                with connect(autocommit=True):
                    break
            except psycopg.OperationalError:
                time.sleep(1)
        else:
            raise RuntimeError("disposable PostgreSQL unavailable")
        with connect(autocommit=True) as c:
            c.execute("CREATE TABLE public.qc_snapshot_test (id integer PRIMARY KEY, value text NOT NULL)")
            c.execute("INSERT INTO public.qc_snapshot_test VALUES (1, 'before snapshot')")
            c.execute("CREATE SEQUENCE public.qc_snapshot_sequence")
            c.execute("SELECT nextval('public.qc_snapshot_sequence')")

    def test_exported_snapshot_restore_and_concurrent_write(self):
        target = NonSeekable()
        def concurrent_write_then_dump(snapshot, member):
            with connect(autocommit=True) as c:
                c.execute("INSERT INTO public.qc_snapshot_test VALUES (2, 'after snapshot')")
            return dump(snapshot, member)
        with connect() as c:
            proof = M.bundle_snapshot(c, concurrent_write_then_dump, target)
        self.assertEqual(proof["public_rows"], 1)
        self.assertFalse(proof["sequence_values_mvcc"])
        with zipfile.ZipFile(io.BytesIO(target.buffer.getvalue())) as z:
            self.assertEqual(z.namelist(), ["database.dump", "public-manifest.json", "capture.json"])
            self.assertIsNone(z.testzip())
            raw = z.read("database.dump")
            expected_raw = z.read("public-manifest.json")
            expected = json.loads(expected_raw)
            evidence = json.loads(z.read("capture.json"))
            self.assertEqual(evidence["dump"], {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)})
            self.assertEqual(evidence["public_manifest_file_sha256"], hashlib.sha256(expected_raw).hexdigest())
            self.assertEqual(evidence["public_manifest_sha256"], expected["database_sha256"])
        docker("createdb", "-U", "postgres", "qc_snapshot_restore")
        docker("pg_restore", "-U", "postgres", "-d", "qc_snapshot_restore",
               "--exit-on-error", "--no-owner", "--no-acl", input=raw, capture_output=True)
        with connect("qc_snapshot_restore") as c:
            c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            restored = M.manifest.build_manifest_on_connection(c)
            self.assertEqual(restored, expected)
            self.assertEqual(c.execute("SELECT count(*) FROM qc_snapshot_test").fetchone()[0], 1)
        with connect() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM qc_snapshot_test").fetchone()[0], 2)

    def test_hybrid_encrypted_bundle_to_isolated_restore(self):
        target = NonSeekable()
        with connect() as c:
            M.bundle_snapshot(c, dump, target)
        # All command arguments referring to scratch files originate in a
        # new private directory, independent of the environment fixture path.
        # Only the disposable CI identity is read through the trusted-file
        # policy. The synthetic plaintext bundle travels through stdin.
        with tempfile.TemporaryDirectory(prefix="qc-pg-snapshot-", dir="/tmp") as work:
            d = Path(work)
            raw = target.buffer.getvalue()
            identity = d / "identity.txt"
            fd = os.open(identity, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(CI_IDENTITY)
            encrypted = d / "fixture.age"
            adapter = PATH.with_name("encrypt-backup-pq.py")
            verifier = PATH.with_name("verify-postgres-snapshot.py")
            subprocess.run([sys.executable, str(adapter), "--output", str(encrypted),
                            "--", "/usr/bin/cat"], input=raw, check=True, timeout=60)
            sha = hashlib.sha256(encrypted.read_bytes()).hexdigest()
            cmd = [sys.executable, str(verifier), "--archive", str(encrypted),
                   "--identity", str(identity), "--sha256", sha, "--emit-dump"]
            result = subprocess.run(cmd, check=True, capture_output=True, timeout=60)
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                expected = json.loads(z.read("public-manifest.json"))
                self.assertEqual(result.stdout, z.read("database.dump"))
            docker("createdb", "-U", "postgres", "qc_encrypted_restore")
            docker("pg_restore", "-U", "postgres", "-d", "qc_encrypted_restore",
                   "--exit-on-error", "--no-owner", "--no-acl", input=result.stdout, capture_output=True)
            with connect("qc_encrypted_restore") as c:
                c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                self.assertEqual(M.manifest.build_manifest_on_connection(c), expected)
            bad = bytearray(encrypted.read_bytes())
            bad[-1] ^= 1
            encrypted.write_bytes(bad)
            # Re-pin corrupted bytes so the AEAD check, not only the SHA check, is exercised.
            cmd[cmd.index("--sha256") + 1] = hashlib.sha256(bad).hexdigest()
            failed = subprocess.run(cmd, capture_output=True, timeout=60)
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(failed.stdout, b"")

    def test_sequence_drift_rejected(self):
        def change_sequence_then_dump(snapshot, member):
            with connect(autocommit=True) as c:
                c.execute("SELECT nextval('public.qc_snapshot_sequence')")
            return dump(snapshot, member)
        with connect() as c:
            with self.assertRaisesRegex(M.logical.PolicyError, "sequence observations changed"):
                M.bundle_snapshot(c, change_sequence_then_dump, NonSeekable())

    def test_manifest_rejects_read_write_transaction(self):
        with connect() as c:
            with self.assertRaisesRegex(RuntimeError, "read-only repeatable-read"):
                M.manifest.build_manifest_on_connection(c)

    def test_invalid_dump_signature_rejected(self):
        with self.assertRaises(M.logical.PolicyError):
            M.copy_dump(io.BytesIO(b"invalid"), io.BytesIO())


if __name__ == "__main__":
    unittest.main(verbosity=2)
