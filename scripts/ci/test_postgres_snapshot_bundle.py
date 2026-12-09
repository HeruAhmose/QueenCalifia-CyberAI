"""Real disposable PostgreSQL integration test; no external database access."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import time
import unittest
import zipfile

import psycopg

PATH = Path(__file__).resolve().parents[1] / "edge/produce-postgres-snapshot.py"
SPEC = importlib.util.spec_from_file_location("snapshot_producer", PATH)
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
NAME = os.environ["QC_CI_PG_CONTAINER"]
PORT = int(os.environ["QC_CI_PG_PORT"])


def connect(db="postgres", autocommit=False):
    return psycopg.connect(host="127.0.0.1", port=PORT, dbname=db, user="postgres",
                           password="qc-ci-disposable-only", connect_timeout=3,
                           sslmode="disable", autocommit=autocommit)


def docker(*args, **kwargs):
    return subprocess.run(["docker", "exec", "-i", NAME, *args],
                          check=True, timeout=45, **kwargs)


class NonSeekable:
    def __init__(self):
        self.buffer = io.BytesIO()

    def write(self, value):
        return self.buffer.write(value)

    def flush(self):
        pass


def dump(snapshot, member):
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
