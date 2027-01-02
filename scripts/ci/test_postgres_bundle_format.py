"""Offline format-policy tests, not evidence of native PostgreSQL restoration."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile

path = Path(__file__).resolve().parents[1] / "edge/verify-postgres-snapshot.py"
spec = importlib.util.spec_from_file_location("bundle_verify", path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
DUMP = b"PGDMPsynthetic-fixture-not-a-real-dump"
LIMIT = 1024 * 1024


def fixture():
    source = {"kind": "queen-califia-postgres-database-manifest",
              "version": 1, "postgresql_major": 18, "schema": "public",
              "tables": {}, "sequences": {}}
    source["database_sha256"] = M.manifest.database_manifest_sha256(source)
    raw = json.dumps(source).encode()
    proof = {"schema": "queen-califia-postgres-snapshot-bundle-v1",
             "dump": {"sha256": hashlib.sha256(DUMP).hexdigest(), "bytes": len(DUMP)},
             "public_manifest_sha256": source["database_sha256"],
             "public_manifest_file_sha256": hashlib.sha256(raw).hexdigest(),
             "exported_snapshot_used": True, "public_sequence_observations_equal": True,
             "sequence_values_mvcc": False, "isolated_restore_verified": False,
             "cluster_recovery_verified": False, "public_tables": 0,
             "public_sequences": 0, "public_rows": 0}
    return [("database.dump", DUMP), ("public-manifest.json", raw),
            ("capture.json", json.dumps(proof).encode())]


def make_zip(entries, compression=zipfile.ZIP_STORED):
    stream = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(stream, "w", compression=compression) as z:
            for name, raw in entries:
                z.writestr(name, raw)
    stream.seek(0)
    return stream


class BundleFormatContract(unittest.TestCase):
    def reject(self, entries, **kwargs):
        with self.assertRaises((ValueError, RuntimeError, zipfile.BadZipFile)):
            z, _, _ = M.checked_bundle(make_zip(entries, **kwargs), LIMIT)
            z.close()

    def test_recovery_input_descriptor_and_path_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp).resolve()
            p = d / "input"
            p.write_bytes(b"synthetic")
            with M.open_recovery_input(p, 64) as fd:
                p.rename(d / "original")
                p.write_bytes(b"changed")
                self.assertEqual(fd.read(), b"synthetic")
            link = d / "link"
            link.symlink_to(p)
            for bad in (link, d, Path("relative"), p):
                with self.subTest(bad=bad):
                    with self.assertRaises((ValueError, OSError)):
                        M.open_recovery_input(bad, 1)

    def test_encryption_publication_private_directory_and_nonreplacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp).resolve()
            candidate = d / "candidate"
            candidate.write_bytes(b"synthetic")
            output = d / "output.age"
            with M.adapter.private_output_parent(output) as fd:
                M.adapter.publish_candidate(candidate, output, fd)
                with self.assertRaises(FileExistsError):
                    M.adapter.publish_candidate(candidate, output, fd)
            self.assertEqual(output.read_bytes(), b"synthetic")
            with self.assertRaises(M.adapter.PolicyError):
                with M.adapter.private_output_parent(output):
                    pass
            output.unlink()
            link = d / "link"
            link.symlink_to(d, target_is_directory=True)
            with self.assertRaises(M.adapter.PolicyError):
                with M.adapter.private_output_parent(link / "output.age"):
                    pass

    def test_valid_fixture_structure(self):
        z, _, proof = M.checked_bundle(make_zip(fixture()), LIMIT)
        with z:
            self.assertEqual(z.read("database.dump"), DUMP)
        self.assertFalse(proof["isolated_restore_verified"])

    def test_unsafe_members(self):
        entries = fixture()
        self.reject(entries + [entries[0]])
        self.reject([("../database.dump", DUMP), *entries[1:]])
        self.reject(entries[:-1])
        self.reject(entries, compression=zipfile.ZIP_DEFLATED)

    def test_internal_binding_mismatch(self):
        entries = fixture()
        self.reject([("database.dump", DUMP + b"x"), *entries[1:]])
        proof = json.loads(entries[2][1])
        proof["public_manifest_file_sha256"] = "0" * 64
        self.reject([*entries[:2], ("capture.json", json.dumps(proof).encode())])
        proof = json.loads(entries[2][1])
        proof["isolated_restore_verified"] = True
        self.reject([*entries[:2], ("capture.json", json.dumps(proof).encode())])

    def test_duplicate_json_and_limits(self):
        entries = fixture()
        self.reject([*entries[:2], ("capture.json", b'{"schema":"x","schema":"y"}')])
        with self.assertRaises(ValueError):
            M.checked_bundle(make_zip(entries), 8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
