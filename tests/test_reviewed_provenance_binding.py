"""Offline exact provenance-binding regressions for reviewed relation proofs."""
from dataclasses import replace
from hashlib import sha256
import json
import socket
from unittest import TestCase, mock

from backend.modules.conversation import reviewed_relationships as rr
from backend.modules.conversation import specialists


def _fact(record_id, source_id, subject, relation, obj):
    fact = specialists.ReviewedFact(
        record_id, source_id, subject, relation, obj, "", True
    )
    return replace(fact, sha256=fact.expected_digest())


def _source(fact):
    return {
        "record_id": fact.record_id,
        "source_id": fact.source_id,
        "fact_sha256": fact.sha256,
        "source_sha256": sha256(b"fictional reviewed source").hexdigest(),
        "source_url": "https://example.invalid/fixture",
    }


class ReviewedProvenanceBindingTest(TestCase):
    def setUp(self):
        guard = mock.patch.object(
            socket.socket, "connect", side_effect=AssertionError("network blocked")
        )
        guard.start()
        self.addCleanup(guard.stop)
        self.first = _fact("r1", "source1", "Example Park", "located_in", "Example City")
        self.second = _fact("r2", "source2", "Example City", "located_in", "Example Region")
        self.stale = _fact("r1", "source1", "Example Park", "located_in", "Other City")
        self.source = _source(self.first)
        self.question = "Which fictional region contains Example Park?"
        self.proposal = json.dumps({
            "question_sha256": sha256(self.question.encode()).hexdigest(),
            "subject": "Example Park",
            "relations": ["located_in"],
        })

    def _assert_held(self, facts, sources, relations="located_in"):
        result = rr.add_relation_provenance(
            specialists.try_specialist_reply(
                f"Evidence path: Example Park | {relations}", evidence=facts
            ),
            sources,
        )
        self.assertFalse(result["proof_verified"])
        self.assertNotIn("proof", result)
        proposal = json.loads(self.proposal)
        proposal["relations"] = relations.split(" | ")
        result = rr.verify_semantic_proposal(
            self.question, json.dumps(proposal), facts, sources
        )
        self.assertEqual(result, {"status": "held", "answer_verified": False})

    def test_exact_source_and_edge_digest_preserved(self):
        sources = {"r1": self.source, "r2": _source(self.second)}
        facts = [self.first, self.second]
        result = rr.add_relation_provenance(
            specialists.try_specialist_reply(
                "Evidence path: Example Park | located_in | located_in", evidence=facts
            ), sources
        )
        self.assertTrue(result["proof_verified"])
        for link in result["proof"]["links"]:
            for record in link["records"]:
                source = record["reviewed_source"]
                self.assertEqual(record["record_id"], source["record_id"])
                self.assertEqual(record["source_id"], source["source_id"])
                self.assertEqual(record["sha256"], source["fact_sha256"])
        proposal = json.loads(self.proposal)
        proposal["relations"] = ["located_in", "located_in"]
        conditional = rr.verify_semantic_proposal(
            self.question, json.dumps(proposal), facts, sources
        )
        self.assertEqual(conditional["status"], "conditional_path_verified")
        self.assertFalse(conditional["answer_verified"])
        self.assertFalse(conditional["semantic_interpretation_qualified"])

    def test_changed_fact_cannot_reuse_old_source_approval(self):
        self._assert_held([self.stale], {"r1": self.source})

    def test_wrong_embedded_record_identity_held(self):
        self._assert_held([self.first], {"r1": {**self.source, "record_id": "r2"}})

    def test_missing_embedded_record_identity_held(self):
        self._assert_held([self.first], {"r1": {
            k: v for k, v in self.source.items() if k != "record_id"
        }})

    def test_wrong_source_identity_held(self):
        self._assert_held([self.first], {"r1": {**self.source, "source_id": "other"}})

    def test_missing_fact_digest_held(self):
        self._assert_held([self.first], {"r1": {
            k: v for k, v in self.source.items() if k != "fact_sha256"
        }})

    def test_wrong_fact_digest_held(self):
        self._assert_held([self.first], {"r1": {**self.source, "fact_sha256": "d" * 64}})

    def test_malformed_fact_digest_held(self):
        for bad in (None, 123, "0" * 63, "G" * 64, self.first.sha256.upper()):
            with self.subTest(digest=bad):
                self._assert_held([self.first], {"r1": {**self.source, "fact_sha256": bad}})

    def test_missing_or_malformed_source_held(self):
        for sources in ({}, {"r1": None}, {"r1": []}, {"r1": "source1"}):
            with self.subTest(sources=sources):
                self._assert_held([self.first], sources)

    def test_late_hop_mismatch_holds_whole_path(self):
        second_source = {**_source(self.second), "fact_sha256": "d" * 64}
        self._assert_held(
            [self.first, self.second], {"r1": self.source, "r2": second_source},
            "located_in | located_in"
        )
