"""Synthetic-only Ed25519 fixtures. No operational keys or private host data."""
import base64
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import independent_evidence_contract as M

NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
COMMIT = "a" * 40
SCOPE = "synthetic-review"


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


class EvidenceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.actors = []
        for name, role in (("operator", "operator"), ("reviewer", "reviewer")):
            key = cls.root / (name + ".pem")
            subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                            "-out", str(key)], check=True, capture_output=True)
            pub = subprocess.check_output(["/usr/bin/openssl", "pkey", "-in", str(key),
                                           "-pubout", "-outform", "DER"])
            cls.actors.append({"actor": name, "role": role, "public_key": b64(pub),
                               "gates": list(M.GATES)})

    def setUp(self):
        self.registry = {"schema": "qc-independent-reviewer-registry-v1", "scope": SCOPE,
                         "synthetic": True, "actors": copy.deepcopy(self.actors)}
        raw = b"synthetic original evidence only"
        self.pin = M.digest(raw)
        self.originals = {self.pin: raw}

    def payload(self, gate, synthetic=True):
        return {"schema": "qc-independent-observation-v1", "gate": gate, "scope": SCOPE,
                "commit": COMMIT, "registry_sha256": M.digest(M.canonical(self.registry)),
                "synthetic": synthetic, "operator": "operator", "reviewer": "reviewer",
                "observed_utc": "2026-12-10T10:00:00Z", "reviewed_utc": "2026-12-10T11:00:00Z",
                "method": "direct-observation", "limitations": [],
                "checks": {name: {"result": "pass", "original_sha256": self.pin}
                           for name in M.GATES[gate]}}

    def sign(self, payload, actor="reviewer"):
        message = self.root / "message"
        message.write_bytes(M.DOMAIN + M.canonical(payload))
        signature = subprocess.check_output(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin",
                                             "-inkey", str(self.root / (actor + ".pem")),
                                             "-in", str(message)])
        return {"payload": payload, "signature": b64(signature)}

    def evaluate(self, receipts, **changes):
        reg = M.canonical(self.registry)
        args = dict(expected_commit=COMMIT, expected_scope=SCOPE, now=NOW, synthetic=True)
        args.update(changes)
        return M.evaluate(M.canonical({"schema": "qc-independent-evidence-v1", "receipts": receipts}),
                          reg, M.digest(reg), self.originals, **args)

    def test_complete_synthetic_packet_never_authorizes(self):
        out = self.evaluate([self.sign(self.payload(g)) for g in M.GATES])
        self.assertEqual(set(out["gates"].values()), {"synthetic-pass"})
        for key in ("all_reviewer_attestations_pass", "production_authorized",
                    "merge_authorized", "physical_observations_performed"):
            self.assertIs(out[key], False)
        self.assertEqual(set(self.evaluate([])["gates"].values()), {"unverified"})

    def test_review_branch_semantics_with_ephemeral_keys_only(self):
        # Exercise the non-synthetic API branch with disposable test data.
        # This is not an actual independent observation or operational registry.
        self.registry["synthetic"] = False
        receipts = [self.sign(self.payload(g, synthetic=False)) for g in M.GATES]
        out = self.evaluate(receipts, synthetic=False)
        self.assertIs(out["all_reviewer_attestations_pass"], True)
        self.assertEqual(set(out["gates"].values()), {"reviewer-attested-pass"})
        for key in ("physical_observations_performed", "production_authorized", "merge_authorized"):
            self.assertIs(out[key], False)

    def test_receipt_cannot_replay_under_changed_registry(self):
        old = self.sign(self.payload("host-memory"))
        self.registry["actors"][0]["gates"].remove("codeql")
        # Same reviewer key, same gate authority, different pinned registry.
        with self.assertRaises(M.EvidenceError):
            self.evaluate([old])
        self.assertEqual(self.evaluate([self.sign(self.payload("host-memory"))])["gates"]["host-memory"],
                         "synthetic-pass")

    def test_tamper_and_wrong_signer(self):
        p = self.payload("host-memory")
        signed = self.sign(p)
        signed["payload"]["method"] = "private-original-review"
        with self.assertRaises(M.EvidenceError):
            self.evaluate([signed])
        with self.assertRaises(M.EvidenceError):
            self.evaluate([self.sign(self.payload("host-memory"), "operator")])

    def test_context_age_and_independence(self):
        for changes in ({"commit": "b"*40}, {"scope": "other"}, {"synthetic": False},
                        {"observed_utc": "2026-12-08T10:00:00Z"},
                        {"reviewed_utc": "2026-12-10T13:00:00Z"},
                        {"reviewer": "operator"}, {"reviewer": "unknown"}):
            with self.subTest(changes=changes), self.assertRaises(M.EvidenceError):
                self.evaluate([self.sign({**self.payload("host-memory"), **changes})])
        with self.assertRaises(M.EvidenceError):
            self.evaluate([], synthetic=False)

    def test_original_integrity_and_completeness(self):
        p = self.payload("recovery-media")
        del p["checks"]["independent_custody"]
        with self.assertRaises(M.EvidenceError):
            self.evaluate([self.sign(p)])
        good = self.sign(self.payload("recovery-media"))
        with self.assertRaises(M.EvidenceError):
            self.evaluate([good, good])
        raw = self.originals.pop(self.pin)
        with self.assertRaisesRegex(M.EvidenceError, "original evidence missing"):
            self.evaluate([good])
        self.originals[self.pin] = b"altered"
        with self.assertRaisesRegex(M.EvidenceError, "original evidence missing"):
            self.evaluate([good])
        self.originals[self.pin] = raw

    def test_negative_observation_and_limitations_never_pass(self):
        p = self.payload("delivery-account")
        p["checks"]["sudo_denial"]["result"] = "fail"
        self.assertEqual(self.evaluate([self.sign(p)])["gates"]["delivery-account"], "review-required")
        p = self.payload("delivery-account")
        p["limitations"] = ["synthetic incomplete observation"]
        self.assertEqual(self.evaluate([self.sign(p)])["gates"]["delivery-account"], "review-required")

    def test_registry_pin_duplicate_actor_and_key_reuse(self):
        raw = M.canonical(self.registry)
        packet = M.canonical({"schema": "qc-independent-evidence-v1", "receipts": []})
        with self.assertRaises(M.EvidenceError):
            M.evaluate(packet, raw, "0"*64, self.originals, expected_commit=COMMIT,
                       expected_scope=SCOPE, now=NOW, synthetic=True)
        saved = copy.deepcopy(self.registry)
        self.registry["actors"][1]["public_key"] = self.registry["actors"][0]["public_key"]
        with self.assertRaisesRegex(M.EvidenceError, "reused reviewer key"):
            self.evaluate([])
        self.registry = copy.deepcopy(saved)
        self.registry["actors"][1]["actor"] = "operator"
        with self.assertRaisesRegex(M.EvidenceError, "invalid actor role"):
            self.evaluate([])
        with self.assertRaises(M.EvidenceError):
            M.strict_json(b'{"schema":"a","schema":"b"}')

    def test_actor_gate_scope_and_unknown_fields(self):
        self.registry["actors"][1]["gates"] = ["host-memory"]
        p = self.payload("codeql")
        with self.assertRaisesRegex(M.EvidenceError, "actor scope mismatch"):
            self.evaluate([self.sign(p)])
        self.registry["actors"][1]["gates"] = list(M.GATES)
        p = self.payload("codeql")
        p["production_authorized"] = True
        with self.assertRaisesRegex(M.EvidenceError, "unexpected evidence fields"):
            self.evaluate([self.sign(p)])


if __name__ == "__main__":
    unittest.main(verbosity=2)
