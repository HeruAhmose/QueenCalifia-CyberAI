"""Offline operator-harness tests; never invokes a real database or Docker."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

EDGE = Path(__file__).resolve().parents[1] / "edge"
sys.path.insert(0, str(EDGE))
spec = importlib.util.spec_from_file_location("host_candidate", EDGE / "accept-pq-host-candidates.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def fixture(**kw):
    d = {"at_utc": "2026-12-09T00:00:00Z", "monotonic": 10.0,
         "mem_available_bytes": 3 * M.policy.GIB, "swap_total_bytes": 0,
         "swap_devices": 0, "swap_in_pages": 10, "swap_out_pages": 20,
         "oom_kills": 0, "cpu_total_ticks": 1000, "cpu_idle_ticks": 500,
         "load1": 0.5}
    d.update(kw)
    return d


class HostCandidateContract(unittest.TestCase):
    def test_docker_json_capabilities_fail_closed(self):
        good = {"MemoryLimit": True, "SwapLimit": True, "CpuCfsQuota": True, "PidsLimit": True}
        with patch.object(M.valkey, "query", return_value=json.dumps(good)) as query:
            self.assertEqual(M.docker_capabilities(), good)
            query.assert_called_once_with("info", "--format", "{{json .}}")
        for key in good:
            for value in (False, None, "true", 1):
                bad = dict(good)
                bad[key] = value
                with patch.object(M.valkey, "query", return_value=json.dumps(bad)):
                    with self.assertRaises(M.policy.ResourcePolicyError):
                        M.docker_capabilities()
        for bad in ([], {}, {"CPUCfsQuota": True}):
            with patch.object(M.valkey, "query", return_value=json.dumps(bad)):
                with self.assertRaises(M.policy.ResourcePolicyError):
                    M.docker_capabilities()

    def test_monitor_rejects_resource_changes(self):
        first = fixture()
        M.check_sample(first, first)
        for updates in ({"swap_devices": 1}, {"swap_total_bytes": 4096},
                        {"mem_available_bytes": M.RESERVE - 1}, {"swap_in_pages": 11},
                        {"swap_out_pages": 21}, {"oom_kills": 1}):
            with self.subTest(updates=updates):
                with self.assertRaises(M.policy.ResourcePolicyError):
                    M.check_sample(first, fixture(**updates))

    def test_resource_measurement_summary(self):
        first = fixture()
        last = fixture(monotonic=12.5, cpu_total_ticks=1400, cpu_idle_ticks=800,
                       mem_available_bytes=2*M.policy.GIB, load1=1.25)
        r = M.summarize([first, last])
        self.assertEqual(r["duration_seconds"], 2.5)
        self.assertEqual(r["mean_guest_cpu_busy_pct"], 25.0)
        self.assertEqual(r["min_mem_available_bytes"], 2*M.policy.GIB)
        self.assertEqual(r["peak_load1"], 1.25)
        self.assertEqual(r["oom_kill_delta"], 0)

    def test_observation_detects_pressure(self):
        with patch.object(M, "sample", side_effect=[fixture(), fixture(oom_kills=1)]), patch.object(M.time, "sleep"):
            with self.assertRaises(M.policy.ResourcePolicyError):
                M.observe(1)

    def test_capture_is_explicit_and_no_live_operations_in_test(self):
        from argparse import Namespace
        with patch.object(M, "preflight", return_value=(("a","b","c"), {})), patch.object(M, "run_capture") as capture:
            with patch.object(M.argparse.ArgumentParser, "parse_args", return_value=Namespace(commit="a"*40, capture=False)):
                M.main()
            capture.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
