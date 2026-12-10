"""Offline synthetic governance signatures and negative controls."""
import base64
import copy
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import independent_evidence_contract as E
import evidence_governance as G

NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
COMMIT = "a"*40
SCOPE = "synthetic-issuance-1"


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


class GovernanceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.keys = {}
        for name in ("governance", "operator", "reviewer"):
            key = cls.root / (name + ".pem")
            subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                            "-out", str(key)], check=True, capture_output=True)
            cls.keys[name] = subprocess.check_output(["/usr/bin/openssl", "pkey",
                "-in", str(key), "-pubout", "-outform", "DER"])

    def setUp(self):
        self.reg = {"schema": "qc-independent-reviewer-registry-v1", "scope": SCOPE,
                    "synthetic": True, "actors": [
                    {"actor": n, "role": n, "public_key": b64(self.keys[n]), "gates": list(E.GATES)}
                    for n in ("operator", "reviewer")]}
        self.history = {"schema": "qc-historical-evidence-index-v1", "records": [
            {"id": "historical-1", "sha256": "b"*64, "origin": "operator-reported"}]}
        self.state = {"schema": "qc-evidence-governance-v1", "sequence": 1, "scope": SCOPE,
                      "commit": COMMIT, "synthetic": True,
                      "registry_sha256": E.digest(E.canonical(self.reg)),
                      "historical_sha256": E.digest(E.canonical(self.history)),
                      "issued_utc": "2026-12-10T09:00:00Z", "expires_utc": "2026-12-10T20:00:00Z",
                      "status": "active", "revoked_keys": []}
        self.original = b"synthetic observation"
        self.pin = E.digest(self.original)

    def sign(self, p, actor):
        msg = self.root / "message"
        msg.write_bytes(E.DOMAIN + E.canonical(p))
        sig = subprocess.check_output(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin",
                "-inkey", str(self.root / (actor + ".pem")), "-in", str(msg)])
        return {"payload": p, "signature": b64(sig)}

    def receipt(self, **changes):
        p = {"schema": "qc-independent-observation-v1", "gate": "host-memory", "scope": SCOPE,
             "commit": COMMIT, "registry_sha256": self.state["registry_sha256"], "synthetic": True,
             "operator": "operator", "reviewer": "reviewer",
             "observed_utc": "2026-12-10T10:00:00Z", "reviewed_utc": "2026-12-10T11:00:00Z",
             "method": "direct-observation", "limitations": [],
             "checks": {k: {"result": "pass", "original_sha256": self.pin} for k in E.GATES["host-memory"]}}
        return self.sign({**p, **changes}, "reviewer")

    def review(self, receipts=None, signer="governance", **overrides):
        env = E.canonical(self.sign(self.state, signer))
        hist = E.canonical(self.history)
        args = dict(root_public_key=self.keys["governance"],
                    root_sha256=E.digest(self.keys["governance"]), current_governance_sha256=E.digest(env),
                    expected_sequence=1, expected_scope=SCOPE, expected_commit=COMMIT,
                    historical_manifest_raw=hist, historical_sha256=E.digest(hist),
                    now=NOW, synthetic=True)
        args.update(overrides)
        packet = E.canonical({"schema": "qc-independent-evidence-v1",
                              "receipts": [] if receipts is None else receipts})
        return G.review(packet, E.canonical(self.reg), {self.pin: self.original}, env, **args)

    def test_valid_and_historical_nonpromotion(self):
        out = self.review([self.receipt()])
        self.assertEqual(out["gates"]["host-memory"], "synthetic-pass")
        self.assertEqual(out["historical_records"], 1)
        for key in ("historical_claims_promoted", "production_authorized", "merge_authorized",
                    "external_currentness_and_independence_attested"):
            self.assertIs(out[key], False)

    def test_stale_cancelled_and_future_state(self):
        for changes in ({"status": "cancelled"}, {"expires_utc": "2026-12-10T12:00:00Z"},
                        {"issued_utc": "2026-12-10T13:00:00Z"},
                        {"expires_utc": "2026-12-12T20:00:00Z"}):
            with self.subTest(changes=changes):
                saved = copy.deepcopy(self.state)
                self.state.update(changes)
                with self.assertRaises(E.EvidenceError):
                    self.review()
                self.state = saved

    def test_independent_root_and_state_pins(self):
        for changes in ({"root_sha256": "0"*64}, {"current_governance_sha256": "0"*64},
                        {"expected_sequence": 2}, {"expected_scope": "different"}):
            with self.subTest(changes=changes), self.assertRaises(E.EvidenceError):
                self.review(**changes)
        with self.assertRaisesRegex(E.EvidenceError, "signature invalid"):
            self.review(signer="reviewer")

    def test_revocation_and_role_separation(self):
        self.state["revoked_keys"] = [E.digest(self.keys["reviewer"])]
        with self.assertRaisesRegex(E.EvidenceError, "revoked"):
            self.review([self.receipt()])
        self.state["revoked_keys"] = []
        self.reg["actors"][1]["public_key"] = b64(self.keys["governance"])
        self.state["registry_sha256"] = E.digest(E.canonical(self.reg))
        with self.assertRaisesRegex(E.EvidenceError, "governance-shared"):
            self.review()

    def test_receipt_before_issuance(self):
        with self.assertRaisesRegex(E.EvidenceError, "predates"):
            self.review([self.receipt(observed_utc="2026-12-10T08:00:00Z")])

    def test_historical_drift_and_origin_upgrade(self):
        self.history["records"][0]["sha256"] = "c"*64
        with self.assertRaisesRegex(E.EvidenceError, "historical index pin"):
            self.review()
        self.history["records"][0]["origin"] = "independently-verified"
        self.state["historical_sha256"] = E.digest(E.canonical(self.history))
        with self.assertRaisesRegex(E.EvidenceError, "historical origin"):
            self.review()


if __name__ == "__main__":
    unittest.main(verbosity=2)
