"""Offline memory-policy tests. Never modifies host swap settings."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import backup_resource_policy as M

EMPTY = "Filename Type Size Used Priority\n"
GOOD = "MemTotal: 4194304 kB\nMemAvailable: 3145728 kB\nSwapTotal: 0 kB\n"


class ResourcePolicyContract(unittest.TestCase):
    def test_no_swap_and_headroom(self):
        self.assertEqual(M.check_memory(GOOD, EMPTY, M.GIB)["MemAvailable"], 3 * M.GIB)

    def test_active_swap_rejected(self):
        with self.assertRaises(M.ResourcePolicyError):
            M.check_memory(GOOD.replace("SwapTotal: 0", "SwapTotal: 1024"), EMPTY, M.GIB)
        with self.assertRaises(M.ResourcePolicyError):
            M.check_memory(GOOD, EMPTY + "/dev/zram0 partition 1024 0 100\n", M.GIB)

    def test_missing_or_low_memory_rejected(self):
        for raw, swaps in ((GOOD.replace("MemAvailable: 3145728", "MemAvailable: 1024"), EMPTY),
                           (GOOD.replace("SwapTotal: 0 kB", ""), EMPTY), (GOOD, "")):
            with self.assertRaises(M.ResourcePolicyError):
                M.check_memory(raw, swaps, M.GIB)

    def test_container_resource_limits(self):
        args = M.docker_limits(256)
        self.assertEqual(args[args.index("--memory")+1], "256m")
        self.assertEqual(args[args.index("--memory-swap")+1], "256m")
        self.assertEqual(args[args.index("--pids-limit")+1], "64")
        with self.assertRaises(M.ResourcePolicyError):
            M.docker_limits(1024)


if __name__ == "__main__":
    unittest.main(verbosity=2)
