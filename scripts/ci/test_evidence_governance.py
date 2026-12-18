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
        for name in ("governance", "operator", "reviewer", "next-root"):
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

    def review(self, receipts=None, signer="governance", counter_signer="operator", **overrides):
        env = E.canonical(self.sign(self.state, signer))
        hist = E.canonical(self.history)
        args = dict(root_public_key=self.keys["governance"],
                    root_sha256=E.digest(self.keys["governance"]), current_governance_sha256=E.digest(env),
                    expected_sequence=1, expected_scope=SCOPE, expected_commit=COMMIT,
                    historical_manifest_raw=hist, historical_sha256=E.digest(hist),
                    now=NOW, synthetic=True)
        receipts = [] if receipts is None else receipts
        counters = {"schema": "qc-operator-countersignatures-v1", "signatures": {}}
        for receipt in receipts:
            binding = {"schema": "qc-operator-countersignature-v1",
                       "receipt_sha256": E.digest(E.canonical(receipt)),
                       "governance_state_sha256": E.digest(env)}
            counters["signatures"][receipt["payload"]["gate"]] = self.sign(binding, counter_signer)["signature"]
        args["operator_signatures_raw"] = E.canonical(counters)
        args.update(overrides)
        packet = E.canonical({"schema": "qc-independent-evidence-v1", "receipts": receipts})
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

    def test_required_operator_countersignature(self):
        with self.assertRaisesRegex(E.EvidenceError, "countersignature required"):
            self.review([self.receipt()], operator_signatures_raw=E.canonical({
                "schema": "qc-operator-countersignatures-v1", "signatures": {}}))
        with self.assertRaisesRegex(E.EvidenceError, "signature invalid"):
            self.review([self.receipt()], counter_signer="reviewer")
        self.assertEqual(self.review([self.receipt()])["gates"]["host-memory"], "synthetic-pass")

    def test_historical_reference_index_matches_existing_ledger(self):
        import recovery_evidence_contract as L
        path = Path(__file__).resolve().parents[2] / "docs/evidence/december-2026-historical-index.json"
        raw = path.read_bytes()
        rows = G.historical_index(raw, E.digest(raw), E.digest(raw))
        existing = L.EXPECTED_RECOVERY
        dec = existing["december_recovery_evidence"]
        oauth = dec["restricted_oauth_readback"]
        sqlite = existing["local_sqlite_preservation_evidence"]
        expected = {"december-azure-verification": dec["verification_sha256"],
                    "december-archive": dec["archive_sha256"],
                    "isolated-valkey-restore": dec["isolated_valkey_restore_transcript_sha256"],
                    "windows-oauth-manifest": oauth["windows_manifest_sha256"],
                    "edge-oauth-verification": oauth["restricted_edge_verification_sha256"],
                    "sqlite-archive": sqlite["archive_sha256"],
                    "sqlite-windows-manifest": sqlite["windows_manifest_sha256"]}
        self.assertEqual({row["id"]: row["sha256"] for row in rows}, expected)
        self.assertTrue(all(row["origin"] == "operator-reported" for row in rows))

    def test_dual_signed_rotation_and_rollback(self):
        previous = {"sequence": 7, "state_sha256": "a"*64,
                    "root_sha256": E.digest(self.keys["governance"])}
        pin = E.digest(E.canonical(previous))
        p = {"schema": "qc-governance-checkpoint-transition-v1",
             "previous_checkpoint_sha256": pin, "sequence": 8, "state_sha256": "b"*64,
             "old_root_sha256": previous["root_sha256"],
             "new_root_sha256": E.digest(self.keys["next-root"]),
             "issued_utc": "2026-12-10T09:00:00Z", "expires_utc": "2026-12-10T20:00:00Z"}
        def transition(payload, new_signer="next-root"):
            return E.canonical({"payload": payload,
                "old_signature": self.sign(payload, "governance")["signature"],
                "new_signature": self.sign(payload, new_signer)["signature"]})
        args = dict(previous=previous, previous_sha256=pin, old_root=self.keys["governance"],
                    new_root=self.keys["next-root"],
                    expected_new_root_sha256=E.digest(self.keys["next-root"]), now=NOW)
        raw = transition(p)
        new = G.advance_checkpoint(raw, **args)
        self.assertEqual(new["sequence"], 8)
        self.assertEqual(new["root_sha256"], p["new_root_sha256"])
        for bad in ({"sequence": 7}, {"sequence": 9},
                    {"previous_checkpoint_sha256": "0"*64}, {"state_sha256": "a"*64},
                    {"expires_utc": "2026-12-10T12:00:00Z"}):
            with self.subTest(bad=bad), self.assertRaises(E.EvidenceError):
                G.advance_checkpoint(transition({**p, **bad}), **args)
        with self.assertRaisesRegex(E.EvidenceError, "signature invalid"):
            G.advance_checkpoint(transition(p, "reviewer"), **args)
        with self.assertRaises(E.EvidenceError):
            G.advance_checkpoint(raw, **{**args, "previous": new,
                "previous_sha256": E.digest(E.canonical(new)), "old_root": self.keys["next-root"]})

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
