"""Offline synthetic collection and SARIF tests; no host or network probes."""
from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import independent_evidence_contract as E
import evidence_observation as O


class ObservationContract(unittest.TestCase):
    def test_unknown_is_not_pass(self):
        def denied():
            raise PermissionError("private details")
        self.assertEqual(O.observe(denied), {"status": "unknown", "value": None})
        self.assertEqual(O.observe(lambda: 0), {"status": "observed", "value": 0})

    def test_swap_inventory(self):
        self.assertEqual(O.swap_count("Filename Type Size Used Priority\n"), 0)
        self.assertEqual(O.swap_count("Filename Type Size Used Priority\n/swap file 1 0 -2\n"), 1)
        with self.assertRaises(E.EvidenceError):
            O.swap_count("invalid")

    def test_collection_is_never_attestation(self):
        with patch.object(O, "observe", return_value={"status": "unknown", "value": None}):
            result = O.collect_linux("a"*40, "synthetic-1", datetime(2026, 12, 10, tzinfo=timezone.utc))
        self.assertIs(result["production_authorized"], False)
        self.assertIs(result["independently_verified"], False)
        self.assertIn("actual_deployed_service_identity", result["not_established"])

    def test_sarif_original_locations_and_integrity(self):
        step = lambda n: {"location": {"physicalLocation": {
            "artifactLocation": {"uri": "scripts/test.py"}, "region": {"startLine": n}}}}
        raw = E.canonical({"version": "2.1.0", "runs": [{"results": [
            {"ruleId": "py/path-injection", "codeFlows": [{"threadFlows": [
                {"locations": [step(3), step(8)]}]}]}]}]})
        r = O.trace_inventory(raw, E.digest(raw))
        self.assertEqual(r["results"][0]["paths"][0], [
            {"uri": "scripts/test.py", "line": 3}, {"uri": "scripts/test.py", "line": 8}])
        self.assertIs(r["original_export_provenance_verified"], False)
        self.assertIs(r["alert_instance_mapping_verified"], False)
        with self.assertRaisesRegex(E.EvidenceError, "SARIF digest mismatch"):
            O.trace_inventory(raw, "0"*64)

    def test_sarif_nested_invalid_location_rejected(self):
        raw = E.canonical({"version": "2.1.0", "runs": [{"results": [
            {"ruleId": "py/path-injection", "codeFlows": [{"threadFlows": [
                {"locations": [{"location": {"physicalLocation": {
                    "artifactLocation": {"uri": "scripts/test.py"}, "region": {"startLine": True}}}}]}]}]}]}]})
        with self.assertRaises(E.EvidenceError):
            O.trace_inventory(raw, E.digest(raw))

    def test_no_flow_is_not_trace_evidence(self):
        raw = E.canonical({"version": "2.1.0", "runs": [{"results": [{"ruleId": "py/path-injection"}]}]})
        self.assertEqual(O.trace_inventory(raw, E.digest(raw))["results"][0]["paths"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
