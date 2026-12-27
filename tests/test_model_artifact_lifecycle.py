"""Offline artifact lifecycle tests. Synthetic bytes are never actual weights."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import socket
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from backend.modules.training.artifact_registry import ArtifactRegistry, RegistryError


def digest(value: bytes) -> str:
    return sha256(value).hexdigest()


FIT = digest(b"fixture fit manifest")
CALIBRATION = digest(b"fixture calibration manifest")
TEST = digest(b"fixture test manifest")
RETENTION = digest(b"fixture retention manifest")
ADMISSION = digest(b"fixture admission manifest")
NEUTRAL = digest(b"fixture neutral manifest")
COUNTS = {
    "answer_exact": 80, "evidence_exact": 80, "joint_exact": 80,
    "evidence_precision": 191, "evidence_recall": 191,
    "retention_exact": 25, "neutral_exact": 20,
}


class ArtifactLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.guard = patch.object(socket.socket, "connect", side_effect=AssertionError("network denied"))
        self.guard.start()
        self.addCleanup(self.guard.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "private-fixture.sqlite"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.registry = ArtifactRegistry(self.db)
        self.suite = self.registry.register_suite(
            label="fixture-suite", denominators=COUNTS, fit_manifest_sha256=FIT, calibration_manifest_sha256=CALIBRATION,
            test_manifest_sha256=TEST, retention_manifest_sha256=RETENTION,
            admission_manifest_sha256=ADMISSION, neutral_manifest_sha256=NEUTRAL,
            admission_pool_size=60,
        )

    def register(self, version="v1", blob=b"synthetic model bytes v1"):
        return self.registry.register_artifact(
            version=version, artifact=BytesIO(blob),
            expected_sha256=digest(blob), trainer="trainer-fixture",
            training_manifest_sha256=FIT, source_model_sha256=digest(b"source"),
        )

    def evaluate(self, version="v1", blob=b"synthetic model bytes v1", **overrides):
        fields = dict(version=version, artifact_sha256=digest(blob),
                      suite_sha256=self.suite, evaluator="evaluator-fixture", admission_threshold=.90,
                      evaluation_evidence_sha256=digest(b"synthetic evaluation proof"),
                      source_disjointness_verified=True,
                      counts={k: (v, v) for k, v in COUNTS.items()},
                      admitted=40, admitted_correct=40)
        fields.update(overrides)
        return self.registry.record_evaluation(**fields)

    def approval(self, version, blob, receipt, generation, **overrides):
        fields = dict(version=version, artifact=blob, receipt_sha256=receipt,
                      reviewer="reviewer-fixture",
                      approval_evidence_sha256=digest(f"review {generation} {version}".encode()),
                      expected_generation=generation)
        fields.update(overrides)
        return fields

    def test_register_digest_stream_idempotence_and_conflict(self):
        descriptor = self.register()
        self.assertEqual(descriptor, self.register())
        with self.assertRaises(RegistryError):
            self.register(blob=b"other bytes")
        with self.assertRaises(RegistryError):
            self.registry.register_artifact(
                version="v2", artifact=b"bad", expected_sha256=digest(b"expected"),
                trainer="trainer", training_manifest_sha256=FIT,
                source_model_sha256=digest(b"source"),
            )
        self.assertIsNone(self.registry.active_candidate().version)
        self.assertEqual(len(self.registry.history()), 0)

    def test_suite_requires_finite_complete_scope_and_distinct_manifests(self):
        fields = dict(label="bad-suite", denominators=COUNTS, fit_manifest_sha256=FIT,
                      calibration_manifest_sha256=CALIBRATION, test_manifest_sha256=TEST, retention_manifest_sha256=RETENTION,
                      admission_manifest_sha256=ADMISSION, neutral_manifest_sha256=NEUTRAL,
                      admission_pool_size=60)
        for replacement in (
            {"test_manifest_sha256": FIT},
            {"denominators": {"answer_exact": 80}},
            {"denominators": {**COUNTS, "answer_exact": 1, "evidence_exact": 1, "joint_exact": 1}},
            {"minimum_admitted": 39}, {"admission_pool_size": 39},
            {"denominators": {**COUNTS, "answer_exact": True}},
        ):
            with self.subTest(replacement=replacement), self.assertRaises(RegistryError):
                self.registry.register_suite(**{**fields, **replacement})

    def test_evaluation_is_independent_immutable_and_not_promotion(self):
        self.register()
        receipt = self.evaluate()
        self.assertEqual(receipt, self.evaluate())
        qualification = self.registry.qualification(receipt)
        self.assertTrue(qualification["qualified"])
        self.assertFalse(qualification["production_authorized"])
        self.assertEqual(qualification["scope"], "finite-reviewed-private-benchmark")
        self.assertGreaterEqual(qualification["wilson_lower"], .90)
        self.assertEqual(self.registry.active_candidate().generation, 0)
        for sql in (
            "UPDATE qc_model_artifacts SET trainer='other'",
            "DELETE FROM qc_model_artifacts",
            "INSERT OR REPLACE INTO qc_model_artifacts SELECT version,artifact_sha256,artifact_bytes,trainer,training_manifest_sha256,source_model_sha256,descriptor_json,descriptor_sha256 FROM qc_model_artifacts",
            "UPDATE qc_model_suites SET suite_json='{}'",
            "DELETE FROM qc_model_suites",
            "UPDATE qc_model_evaluations SET receipt_json='{}'",
            "DELETE FROM qc_model_evaluations",
        ):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()
        with self.assertRaises(RegistryError):
            self.evaluate(evaluator="trainer-fixture")
        with self.assertRaises(RegistryError):
            self.evaluate(artifact_sha256=digest(b"other"))
        with self.assertRaises(RegistryError):
            self.evaluate(admission_threshold=.80)

    def test_failed_or_vacuous_metrics_and_confidence_cannot_promote(self):
        self.register()
        for override in (
            {"counts": {**{k: (v,v) for k,v in COUNTS.items()}, "joint_exact": (79,80)}},
            {"counts": {**{k: (v,v) for k,v in COUNTS.items()}, "evidence_precision": (0,0)}},
            {"counts": {**{k: (v,v) for k,v in COUNTS.items()}, "joint_exact": (1,1)}},
            {"admitted": 39, "admitted_correct": 39},
            {"admitted": 40, "admitted_correct": 39},
            {"source_disjointness_verified": False},
        ):
            with self.subTest(override=override):
                receipt = self.evaluate(**override)
                self.assertFalse(self.registry.qualification(receipt)["qualified"])
                with self.assertRaises(RegistryError):
                    self.registry.promote(**self.approval("v1", b"synthetic model bytes v1", receipt, 0))
        self.assertIsNone(self.registry.active_candidate().version)
        self.assertEqual(self.registry.history(), ())

    def test_distinct_reviewer_and_exact_bytes_receipt(self):
        self.register()
        receipt = self.evaluate()
        for override in (
            {"reviewer": "trainer-fixture"}, {"reviewer": "evaluator-fixture"},
            {"artifact": b"tampered"}, {"expected_generation": 1},
            {"approval_evidence_sha256": digest(b"synthetic evaluation proof")},
        ):
            with self.subTest(override=override), self.assertRaises(RegistryError):
                self.registry.promote(**self.approval("v1", b"synthetic model bytes v1", receipt, 0, **override))
        result = self.registry.promote(**self.approval("v1", b"synthetic model bytes v1", receipt, 0))
        self.assertEqual(result.generation, 1)
        self.assertEqual(result.version, "v1")
        self.assertEqual(self.registry.verify_selected(BytesIO(b"synthetic model bytes v1")), result)
        with self.assertRaises(RegistryError):
            self.registry.verify_selected(b"tampered")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM qc_model_reviews")
        self.db.rollback()

    def test_atomic_failure_rolls_back_review_and_pointer(self):
        self.register()
        receipt = self.evaluate()
        self.db.execute("""
            CREATE TRIGGER test_abort_pointer BEFORE UPDATE ON qc_private_candidate
            BEGIN SELECT RAISE(ABORT, 'synthetic fault'); END
        """)
        self.db.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            self.registry.promote(**self.approval("v1", b"synthetic model bytes v1", receipt, 0))
        self.assertEqual(self.registry.active_candidate().generation, 0)
        self.assertEqual(self.registry.history(), ())
        self.db.execute("DROP TRIGGER test_abort_pointer")
        self.db.commit()
        self.assertEqual(self.registry.promote(**self.approval("v1", b"synthetic model bytes v1", receipt, 0)).generation, 1)

    def test_reviewed_rollback_and_approval_replay(self):
        blobs = {f"v{i}": f"synthetic model bytes v{i}".encode() for i in range(1,4)}
        receipts = {}
        for ver, blob in blobs.items():
            self.register(ver, blob)
            receipts[ver] = self.evaluate(ver, blob)
        first = self.approval("v1", blobs["v1"], receipts["v1"], 0)
        self.registry.promote(**first)
        self.registry.promote(**self.approval("v2", blobs["v2"], receipts["v2"], 1))
        with self.assertRaises(RegistryError):
            self.registry.rollback(**self.approval("v3", blobs["v3"], receipts["v3"], 2))
        with self.assertRaises(RegistryError):
            self.registry.rollback(**self.approval("v1", blobs["v1"], receipts["v1"], 2,
                approval_evidence_sha256=first["approval_evidence_sha256"]))
        result = self.registry.rollback(**self.approval("v1", blobs["v1"], receipts["v1"], 2))
        self.assertEqual((result.generation, result.version), (3, "v1"))
        history = self.registry.history()
        self.assertEqual([r["action"] for r in history], ["promote", "promote", "rollback"])
        self.assertEqual([r["target_version"] for r in history], ["v1", "v2", "v1"])
        self.assertEqual(self.registry.verify_selected(blobs["v1"]), result)
        # Repointing directly to an older qualified review cannot impersonate
        # an explicitly approved rollback; the latest generation must match.
        self.db.execute("UPDATE qc_private_candidate SET generation=2, version='v2', artifact_sha256=?, receipt_sha256=?",
                        (digest(blobs["v2"]), receipts["v2"]))
        self.db.commit()
        with self.assertRaisesRegex(RegistryError, "latest reviewed history"):
            self.registry.verify_selected(blobs["v2"])

    def test_concurrent_reviews_use_generation_compare_and_swap(self):
        blobs = {f"v{i}": f"synthetic model bytes v{i}".encode() for i in range(1,3)}
        receipts = {}
        for version, blob in blobs.items():
            self.register(version, blob)
            receipts[version] = self.evaluate(version, blob)
        barrier = threading.Barrier(2)
        answers = []
        def worker(version):
            with sqlite3.connect(self.path, timeout=10) as db:
                registry = ArtifactRegistry(db)
                barrier.wait(timeout=5)
                try:
                    registry.promote(**self.approval(version, blobs[version], receipts[version], 0))
                except RegistryError:
                    answers.append("rejected")
                else:
                    answers.append("committed")
        threads = [threading.Thread(target=worker, args=(v,)) for v in blobs]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=12)
        self.assertEqual(sorted(answers), ["committed","rejected"])
        self.assertEqual(len(self.registry.history()), 1)
        self.assertEqual(self.registry.active_candidate().generation, 1)

    def test_pointer_without_review_cannot_be_verified(self):
        self.register()
        receipt = self.evaluate()
        self.db.execute("UPDATE qc_private_candidate SET generation=1,version='v1',artifact_sha256=?,receipt_sha256=?",
                        (digest(b"synthetic model bytes v1"),receipt))
        self.db.commit()
        with self.assertRaisesRegex(RegistryError, "lacks reviewed history"):
            self.registry.verify_selected(b"synthetic model bytes v1")


if __name__ == "__main__":
    unittest.main()
