"""Offline memory-policy tests. Never modifies host swap settings."""
import os
import sys
import tempfile
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import backup_resource_policy as M

EMPTY = "Filename Type Size Used Priority\n"
GOOD = "MemTotal: 4194304 kB\nMemAvailable: 3145728 kB\nSwapTotal: 0 kB\n"


class ResourcePolicyContract(unittest.TestCase):
    def test_trusted_walk_rejects_writable_ancestor_even_with_private_leaf(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            ancestor = base / "ancestor"
            ancestor.mkdir(mode=0o700)
            leaf = ancestor / "private"
            leaf.mkdir(mode=0o700)
            item = leaf / "input"
            item.write_bytes(b"synthetic")
            item.chmod(0o600)
            fd = M.open_trusted_regular(item)
            with os.fdopen(fd, "rb") as stream:
                self.assertEqual(stream.read(), b"synthetic")
            for mode in (0o770, 0o777, 0o1777):
                ancestor.chmod(mode)
                with self.subTest(mode=mode):
                    with self.assertRaises(M.PathPolicyError):
                        M.open_trusted_directory(leaf)
                    with self.assertRaises(M.PathPolicyError):
                        M.open_trusted_regular(item)
            ancestor.chmod(0o700)

    def test_trusted_walk_rejects_symlink_traversal_and_special_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            target = base / "target"
            target.mkdir(mode=0o700)
            item = target / "input"
            item.write_bytes(b"synthetic")
            link = base / "link"
            link.symlink_to(target, target_is_directory=True)
            final = target / "symlink"
            final.symlink_to(item)
            fifo = target / "fifo"
            os.mkfifo(fifo, 0o600)
            for path in (link / "input", final, fifo, target, base / ".." / base.name / "target" / "input"):
                with self.subTest(path=path):
                    with self.assertRaises((M.PathPolicyError, OSError)):
                        M.open_trusted_regular(path)
            item.chmod(0o666)
            with self.assertRaises(M.PathPolicyError):
                M.open_trusted_regular(item)

    def test_descriptor_survives_path_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            p = base / "input"
            p.write_bytes(b"original")
            fd = M.open_trusted_regular(p)
            with os.fdopen(fd, "rb") as stream:
                p.rename(base / "previous")
                p.write_bytes(b"replacement")
                self.assertEqual(stream.read(), b"original")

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
