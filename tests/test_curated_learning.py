import hashlib
import sqlite3
import unittest

from core.curated_learning import Approval, active, prepare, promote, rollback, stage


class CuratedLearningTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        prepare(self.db)

    def fixture(self, version=1, body=b"Editorial note on weaving"):
        row = Approval("studio", version, "art", hashlib.sha256(body).hexdigest())
        return row, {("studio", version): body}

    def test_default_denies_and_explicit_stage_is_idempotent(self):
        row, inputs = self.fixture()
        self.assertEqual(stage(self.db, (row,), inputs), 0)
        self.assertEqual(stage(self.db, (row,), inputs, enabled=True), 1)
        self.assertEqual(stage(self.db, (row,), inputs, enabled=True), 0)
        self.assertIsNone(active(self.db, "studio"))

    def test_manifest_integrity_and_scope(self):
        row, inputs = self.fixture()
        for manifest, payloads in (
            ((row,), {("studio", 1): b"changed"}),
            ((row,), {**inputs, ("other", 1): b"outside"}),
            ((row, row), inputs),
            ((Approval(row.source, 1, "unknown", row.digest),), inputs),
            ((Approval("../studio", 1, "art", row.digest),), inputs),
        ):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                stage(self.db, manifest, payloads, enabled=True)
        self.assertEqual(stage(self.db, (row,), inputs, enabled=True), 1)

    def test_promotion_and_rollback(self):
        first, a = self.fixture()
        second, b = self.fixture(2, b"Revised editorial note")
        third, c = self.fixture(3, b"Unreviewed note")
        stage(self.db, (first, second, third), a | b | c, enabled=True)
        gates = dict(reviewer_confirmed=True, evaluation_passed=True, canary_passed=True)
        for gate in gates:
            with self.subTest(gate=gate), self.assertRaises(PermissionError):
                promote(self.db, first, **(gates | {gate: False}))
        self.assertIsNone(active(self.db, "studio"))
        promote(self.db, first, **gates)
        promote(self.db, second, **gates)
        self.assertEqual(active(self.db, "studio")[0], 2)
        with self.assertRaises(PermissionError):
            rollback(self.db, "studio", 1)
        with self.assertRaises(ValueError):
            rollback(self.db, "studio", 3, reviewer_confirmed=True)
        rollback(self.db, "studio", 1, reviewer_confirmed=True)
        self.assertEqual(active(self.db, "studio"), (1, first.digest, a[("studio", 1)].decode()))

    def test_immutable_versions_abort_entire_batch(self):
        first, a = self.fixture()
        stage(self.db, (first,), a, enabled=True)
        next_row, b = self.fixture(2)
        changed, c = self.fixture(1, b"Different content")
        with self.assertRaises(ValueError):
            stage(self.db, (next_row, changed), b | c, enabled=True)
        self.assertEqual(stage(self.db, (next_row,), b, enabled=True), 1)
