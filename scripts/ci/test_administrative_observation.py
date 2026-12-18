"""Synthetic administrative observations only."""
from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import independent_evidence_contract as E
import administrative_observation as A

NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)


class AdministrativeContract(unittest.TestCase):
    def setUp(self):
        original = b"synthetic administrative metadata"
        self.pin = E.digest(original)
        self.originals = {self.pin: original}
        self.p = {"schema": "qc-administrative-observations-v1", "scope": "synthetic-1",
                  "commit": "a"*40, "observed_utc": "2026-12-10T10:00:00Z",
                  "administrator": "fixture-admin", "origin": "administrator-reported",
                  "gates": {g: {k: {"status": "observed", "assertion": True,
                                    "original_sha256": self.pin} for k in E.GATES[g]}
                            for g in A.ADMIN_GATES}}

    def intake(self):
        return A.intake(E.canonical(self.p), self.originals, expected_scope="synthetic-1",
                        expected_commit="a"*40, now=NOW)

    def test_positive_is_only_candidate(self):
        result = self.intake()
        self.assertEqual(set(result["gates"].values()), {"candidate-reviewable"})
        for k in ("independently_verified", "production_authorized", "merge_authorized"):
            self.assertIs(result[k], False)

    def test_negative_unknown_and_fabrication(self):
        checks = self.p["gates"]["delivery-account"]
        checks["sudo_denial"]["assertion"] = False
        self.assertEqual(self.intake()["gates"]["delivery-account"], "review-required")
        checks["sudo_denial"] = {"status": "unknown", "assertion": None, "original_sha256": None}
        self.assertEqual(self.intake()["gates"]["delivery-account"], "review-required")
        checks["sudo_denial"]["assertion"] = True
        with self.assertRaisesRegex(E.EvidenceError, "unknown observation"):
            self.intake()

    def test_missing_original_and_incomplete_gate(self):
        self.originals.clear()
        with self.assertRaisesRegex(E.EvidenceError, "original missing"):
            self.intake()
        del self.p["gates"]["recovery-media"]
        with self.assertRaisesRegex(E.EvidenceError, "incomplete administrative gates"):
            self.intake()

    def test_scope_freshness_and_origin(self):
        self.p["observed_utc"] = "2026-12-08T10:00:00Z"
        with self.assertRaisesRegex(E.EvidenceError, "stale"):
            self.intake()
        self.p["observed_utc"] = "2026-12-10T10:00:00Z"
        self.p["origin"] = "independently-verified"
        with self.assertRaisesRegex(E.EvidenceError, "context mismatch"):
            self.intake()


if __name__ == "__main__":
    unittest.main(verbosity=2)
