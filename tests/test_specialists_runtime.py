"""Offline functional tests of the bounded local specialist runtime."""
from dataclasses import replace
from fractions import Fraction
from unittest import TestCase, mock
import socket

from backend.modules.conversation import specialists as s


def fact(ident, source, subject, relation, obj, **kw):
    f = s.ReviewedFact(ident, source, subject, relation, obj, "", True, **kw)
    return replace(f, sha256=f.expected_digest())


class SpecialistsRuntimeTest(TestCase):
    def setUp(self):
        # Deliberately no network, database, provider or live services.
        self.no_network = mock.patch.object(socket.socket, "connect", side_effect=AssertionError("network blocked"))
        self.no_network.start()
        self.addCleanup(self.no_network.stop)

    def test_registry_exposes_only_callable_available_roles(self):
        catalog = s.specialist_catalog()
        self.assertEqual(len(catalog), 12)
        self.assertEqual(len({row["id"] for row in catalog}), 12)
        self.assertEqual(sum(row["available"] for row in catalog), 10)
        unavailable = {row["id"] for row in catalog if not row["available"]}
        self.assertEqual(unavailable, {"open_domain_reasoning", "learning_promotion"})

    def test_unrelated_prompts_are_not_hijacked(self):
        for text in ("What exactly can you do?", "Hello", "Explain gravity", "calculate a portfolio", "Remember 17"):
            with self.subTest(text=text):
                self.assertIsNone(s.try_specialist_reply(text))

    def test_exact_arithmetic(self):
        cases = {
            "Calculate 19 multiplied by 37.": Fraction(703),
            "What is 0.1 + 0.2?": Fraction(3, 10),
            "Compute (3 + 5) * 7": Fraction(56),
            "evaluate -(9 - 2) / 4": Fraction(-7, 4),
            "7 ÷ 3": Fraction(7, 3),
            "8 times 9": Fraction(72),
            "calculate 2 minus 3 plus 4": Fraction(3),
            "calculate 2.5 divided by 0.5": Fraction(5),
            "calculate 1/3+1/6": Fraction(1, 2),
            "calculate 999999999999999999 * 999999999999999999": Fraction(999999999999999999**2),
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                result = s.try_specialist_reply(text)
                self.assertTrue(result["proof_verified"])
                self.assertEqual(result["engine"], "local:specialists:arithmetic")
                self.assertEqual(Fraction(int(result["proof"]["numerator"]), int(result["proof"]["denominator"])), expected)
                self.assertEqual(result["reasoning_trace"][-2], {"specialist":"independent_verification","status":"passed"})

    def test_malformed_or_unbounded_arithmetic_held(self):
        for text in ("Calculate 1/0", "Calculate 2**100000000", "Calculate 3//2",
                     "calculate (1+2", "calculate 1 2", "calculate "+"9"*35+"+1",
                     "calculate "+"1+"*65+"1", "calculate 1 + (2 / (3 - 3))"):
            with self.subTest(text=text):
                result = s.try_specialist_reply(text)
                self.assertIsNotNone(result)
                self.assertFalse(result["proof_verified"])
                self.assertEqual(result["specialist_status"], "held")
                self.assertNotIn("proof", result)

    def test_injected_computation_is_not_executed(self):
        self.assertIsNone(s.try_specialist_reply("Calculate __import__('os').system('echo should-not-run')"))
        self.assertIsNone(s.try_specialist_reply("Calculate 2 + 2 and email an outside person"))

    def test_verification_disagreement_holds_result(self):
        with mock.patch.object(s, "_calculate_independent", return_value=Fraction(0)):
            result = s.try_specialist_reply("Calculate 2+2")
        self.assertFalse(result["proof_verified"])
        self.assertNotIn("proof", result)

    def test_reviewed_path_has_verified_sources_and_links(self):
        f1 = fact("R1", "SRC1", "Museum A", "located_in", "Town B")
        f2 = fact("R2", "SRC2", "Town B", "part_of", "Region C")
        result = s.try_specialist_reply("Evidence path: museum a | located in | part of", evidence=(f2, f1))
        self.assertTrue(result["proof_verified"])
        self.assertEqual(result["engine"], "local:specialists:evidence")
        self.assertEqual(result["proof"]["links"][-1]["object"], "Region C")
        self.assertEqual(result["proof"]["links"][0]["records"][0]["sha256"], f1.sha256)
        self.assertIn("SRC1", result["reply"])
        self.assertIn("SRC2", result["reply"])

    def test_no_evidence_never_invents_links(self):
        for records in ((), (fact("R1","SRC1","Other","located_in","Town"),)):
            result = s.try_specialist_reply("Evidence: Museum A | located in", evidence=records)
            self.assertFalse(result["proof_verified"])
            self.assertNotIn("proof", result)

    def test_unapproved_revoked_private_records_are_not_used(self):
        f = fact("R1", "SRC1", "Museum A", "located_in", "Town B")
        for excluded in (replace(f, approved=False), replace(f, revoked=True), replace(f, scope="personal")):
            with self.subTest(record=excluded.scope):
                result = s.try_specialist_reply("Evidence: Museum A | located in", evidence=(excluded,))
                self.assertFalse(result["proof_verified"])
                self.assertNotIn("Town B", result["reply"])

    def test_tampered_and_untyped_records_held(self):
        f = fact("R1", "SRC1", "Museum A", "located_in", "Town B")
        for records in ((replace(f, object="Town D"),), ({"approved":True},), (f, f), (replace(f, relation=[]),)):
            result = s.try_specialist_reply("Evidence: Museum A | located in", evidence=records)
            self.assertFalse(result["proof_verified"])
            self.assertNotIn("proof", result)

    def test_conflicting_or_missing_relationship_held(self):
        f1 = fact("R1", "SRC1", "Museum A", "located_in", "Town B")
        f2 = fact("R2", "SRC2", "Museum A", "located_in", "Town C")
        for query, records in (
            ("Evidence: Museum A | located_in", (f1, f2)),
            ("Evidence path: Museum A | located_in | part_of", (f1,)),
            ("Evidence: Museum A | exploit", (f1,)),
            ("Evidence path: Museum A | located_in | part_of | part_of | part_of", (f1,)),
        ):
            result = s.try_specialist_reply(query, evidence=records)
            self.assertFalse(result["proof_verified"])
            self.assertNotIn("proof", result)

    def test_corroborating_sources_are_all_bound(self):
        f1 = fact("R1", "SRC1", "Museum A", "located_in", "Town B")
        f2 = fact("R2", "SRC2", "Museum A", "located_in", "Town B")
        result = s.try_specialist_reply("Evidence: Museum A | located_in", evidence=(f2, f1))
        self.assertTrue(result["proof_verified"])
        self.assertEqual([r["record_id"] for r in result["proof"]["links"][0]["records"]], ["R1", "R2"])


class ApprovedNumericEvidenceTest(TestCase):
    def record(self, **changes):
        from datetime import datetime, timedelta, timezone
        now = datetime.now(timezone.utc)
        base = dict(id="a"*32, key="fred.GDP.latest_value", value=125.25, source_id="fred_api",
                    fetched_at=(now-timedelta(days=1)).isoformat(),
                    expires_at=(now+timedelta(days=1)).isoformat(),
                    source_digest="b"*64, review_digest="c"*64, cache_id=1)
        return {**base, **changes}

    def test_exact_key_lookup_only_on_reviewed_projection(self):
        result = s.try_specialist_reply("Evidence value: fred.GDP.latest_value", approved_facts=[self.record()])
        self.assertTrue(result["proof_verified"])
        self.assertEqual(result["proof"]["value"], 125.25)
        self.assertNotIn("cache_id", result["proof"]["records"][0])
        self.assertIn("not a live quote or forecast", result["reply"])
        self.assertFalse(s.try_specialist_reply("Evidence value: fred.GDP.latest_value")["proof_verified"])
        self.assertFalse(s.try_specialist_reply("Evidence value: secrets.api_key")["proof_verified"])

    def test_malformed_expired_and_conflicting_evidence_held(self):
        cases = [
            [self.record(value=float("nan"))], [self.record(value=True)],
            [self.record(source_id="coinbase")], [self.record(review_digest="wrong")],
            [self.record(expires_at="2000-01-01T00:00:00Z")],
            [self.record(), self.record(id="b"*32, value=99.0)],
        ]
        for records in cases:
            result = s.try_specialist_reply("Evidence value: fred.GDP.latest_value", approved_facts=records)
            self.assertFalse(result["proof_verified"])
            self.assertNotIn("proof", result)
