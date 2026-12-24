"""Synthetic, local-only audit receipt evidence integrity qualification."""
import hashlib
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from sovereignty.audit_chain import AuditChain, SQLiteAuditChain, GENESIS_HASH


def fixture():
    return {"case": "fictional review", "evidence": {"items": [{"value": 1}]}}


class TestAuditEvidenceIntegrity(unittest.TestCase):
    def test_caller_nested_alias(self):
        chain = AuditChain()
        record = fixture()
        chain.append(record)
        record["evidence"]["items"][0]["value"] = 99
        self.assertEqual(chain.get_entry(0).record, fixture())
        self.assertEqual(chain.verify(), (True, None))

    def test_append_receipt_alias(self):
        chain = AuditChain()
        receipt = chain.append(fixture())
        receipt.record["evidence"]["items"][0]["value"] = 99
        self.assertEqual(chain.get_entry(0).record, fixture())
        self.assertEqual(chain.verify(), (True, None))

    def test_get_entry_alias(self):
        chain = AuditChain()
        chain.append(fixture())
        chain.get_entry(0).record["evidence"]["items"].append({"value": 2})
        self.assertEqual(chain.get_entry(0).record, fixture())
        self.assertEqual(chain.verify(), (True, None))

    def test_export_alias(self):
        chain = AuditChain()
        chain.append(fixture())
        chain.export_chain()[0]["record"]["evidence"]["items"][0]["value"] = 99
        self.assertEqual(chain.get_entry(0).record, fixture())
        self.assertEqual(chain.verify(), (True, None))

    def test_callback_alias(self):
        retained = []
        chain = AuditChain(persist_fn=retained.append)
        chain.append(fixture())
        retained[0].record["evidence"]["items"][0]["value"] = 99
        self.assertEqual(chain.get_entry(0).record, fixture())
        self.assertEqual(chain.verify(), (True, None))

    def test_callback_failure_no_acknowledgment_or_memory_advance(self):
        attempts = []
        def persist(entry):
            attempts.append(entry.sequence)
            if len(attempts) == 1:
                raise RuntimeError("fictional persistence outage")
        chain = AuditChain(persist_fn=persist)
        with self.assertRaisesRegex(RuntimeError, "fictional persistence outage"):
            chain.append(fixture())
        self.assertEqual(chain.length, 0)
        self.assertEqual(chain.head_hash, GENESIS_HASH)
        self.assertEqual(chain.export_chain(), [])
        self.assertEqual(chain.verify(), (True, None))
        self.assertEqual(chain.append(fixture()).sequence, 0)
        self.assertEqual(attempts, [0, 0])

    def test_sequence_mismatch_detected(self):
        chain = AuditChain()
        chain.append(fixture())
        chain._entries[0] = replace(chain._entries[0], sequence=9)
        self.assertEqual(chain.verify(), (False, 0))
        self.assertFalse(chain.verify_entry(0))

    def test_previous_hash_mismatch_detected(self):
        chain = AuditChain()
        chain.append(fixture())
        chain.append({"second": True})
        chain._entries[1] = replace(chain._entries[1], prev_chain_hash=GENESIS_HASH)
        self.assertEqual(chain.verify(), (False, 1))
        self.assertFalse(chain.verify_entry(1))

    def test_unknown_hash_algorithm_fails_closed(self):
        chain = AuditChain()
        chain.append(fixture())
        chain._entries[0] = replace(chain._entries[0], hash_alg="unsupported-fixture")
        self.assertEqual(chain.verify(), (False, 0))
        self.assertFalse(chain.verify_entry(0))

    def test_in_memory_head_mismatch_detected(self):
        chain = AuditChain()
        chain.append(fixture())
        chain._head = GENESIS_HASH
        self.assertEqual(chain.verify(), (False, 1))

    def test_legacy_canonical_hashes_unchanged_and_restart(self):
        # Independently compute historical format with no new metadata fields.
        record = fixture()
        expected_record = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        expected_chain = hashlib.sha256(f"{GENESIS_HASH}:{expected_record}".encode()).hexdigest()
        with tempfile.TemporaryDirectory(prefix="qc-audit-fixture-") as tmp:
            db = Path(tmp) / "local.db"
            chain = SQLiteAuditChain(str(db), hash_alg="sha256")
            receipt = chain.append(record)
            self.assertEqual(receipt.record_hash, expected_record)
            self.assertEqual(receipt.chain_hash, expected_chain)
            restored = SQLiteAuditChain(str(db), hash_alg="sha256")
            self.assertEqual(restored.get_entry(0).record, record)
            self.assertEqual(restored.verify(), (True, None))
            self.assertEqual(restored.head_hash, expected_chain)

    def test_stale_local_writer_cannot_overwrite_acknowledged_record(self):
        with tempfile.TemporaryDirectory(prefix="qc-audit-fixture-") as tmp:
            db = Path(tmp) / "local.db"
            first, stale = SQLiteAuditChain(str(db)), SQLiteAuditChain(str(db))
            receipt = first.append({"fictional": "first"})
            with self.assertRaisesRegex(RuntimeError, "stale writer"):
                stale.append({"fictional": "second"})
            self.assertEqual(stale.length, 0)
            restored = SQLiteAuditChain(str(db))
            self.assertEqual(restored.length, 1)
            self.assertEqual(restored.head_hash, receipt.chain_hash)
            self.assertEqual(restored.get_entry(0).record, {"fictional": "first"})
            self.assertEqual(restored.verify(), (True, None))

    def test_concurrent_local_writers_can_acknowledge_only_one(self):
        with tempfile.TemporaryDirectory(prefix="qc-audit-fixture-") as tmp:
            db = Path(tmp) / "local.db"
            chains = [SQLiteAuditChain(str(db)), SQLiteAuditChain(str(db))]
            barrier = threading.Barrier(2)
            def write(item):
                i, chain = item
                barrier.wait(timeout=5)
                try:
                    return chain.append({"fictional_writer": i})
                except RuntimeError as exc:
                    if "stale writer" not in str(exc):
                        raise
                    return None
            with ThreadPoolExecutor(max_workers=2) as pool:
                receipts = list(pool.map(write, enumerate(chains)))
            acknowledged = [x for x in receipts if x is not None]
            self.assertEqual(len(acknowledged), 1)
            restored = SQLiteAuditChain(str(db))
            self.assertEqual(restored.length, 1)
            self.assertEqual(restored.head_hash, acknowledged[0].chain_hash)
            self.assertEqual(restored.verify(), (True, None))


if __name__ == "__main__":
    unittest.main()
