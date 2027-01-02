"""Offline memory-policy tests. Never modifies host swap settings."""
import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "edge"))
import backup_resource_policy as M

SPEC = importlib.util.spec_from_file_location(
    "adapter", Path(__file__).resolve().parents[1] / "edge/encrypt-backup-pq.py")
A = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(A)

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

    def test_relative_regular_read_rejects_non_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "input").write_bytes(b"synthetic")
            parent = M.open_trusted_directory(root)
            try:
                for name in ("", ".", "..", "../input", "/etc/passwd", "nested/input", "input\x00suffix"):
                    with self.subTest(name=name), self.assertRaises(M.PathPolicyError):
                        M.open_trusted_regular_at(parent, name)
                with os.fdopen(M.open_trusted_regular_at(parent, "input"), "rb") as stream:
                    self.assertEqual(stream.read(), b"synthetic")
                root.chmod(0o777)
                try:
                    with self.assertRaises(M.PathPolicyError):
                        M.open_trusted_regular_at(parent, "input")
                finally:
                    root.chmod(0o700)
            finally:
                os.close(parent)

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

    def test_producer_descriptor_preserves_python_argv_identity(self):
        # This offline test precedes the existing hosted-runner /opt
        # ownership hardening step. Use the protected distro interpreter
        # and a private synthetic alias rather than trusting toolcache.
        with tempfile.TemporaryDirectory() as tmp:
            alias = Path(tmp).resolve() / "python"
            alias.symlink_to("/usr/bin/python3")
            command = [str(alias), "-c", "import sys; print(sys.executable)"]
            with A.producer_executable(command) as fd:
                result = subprocess.check_output(command,
                                                 executable="/proc/self/fd/" + str(fd),
                                                 pass_fds=(fd,), text=True, timeout=10)
                self.assertEqual(Path(result.strip()), alias)
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_untrusted_or_privileged_producer_target_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            item = root / "candidate"
            item.write_bytes(b"not executed")
            for mode in (0o600, 0o777, 0o4755, 0o2755):
                item.chmod(mode)
                with self.subTest(mode=mode), self.assertRaises(A.PolicyError):
                    with A.producer_executable([str(item)]):
                        self.fail("unsafe executable accepted")
            item.chmod(0o700)
            root.chmod(0o777)
            try:
                with self.assertRaises(A.PolicyError):
                    with A.producer_executable([str(item)]):
                        self.fail("writable ancestor accepted")
            finally:
                root.chmod(0o700)
            for command in ([], ["relative"], [str(root / ".." / root.name / "candidate")]):
                with self.subTest(command=command), self.assertRaises(A.PolicyError):
                    with A.producer_executable(command):
                        self.fail("unsafe executable path accepted")

    def test_executable_alias_ancestry_and_cycles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            good = root / "good"
            good.mkdir(mode=0o700)
            alias = good / "python"
            alias.symlink_to("/usr/bin/python3")
            relative = root / "relative"
            relative.symlink_to("good/python")
            for path in (alias, relative, Path("/bin/sh")):
                with A.producer_executable([str(path)]) as fd:
                    self.assertTrue(os.path.samestat(os.fstat(fd), path.stat()))
            bad = root / "writable"
            bad.mkdir(mode=0o700)
            (bad / "python").symlink_to("/usr/bin/python3")
            indirect = root / "indirect"
            indirect.symlink_to("writable/python")
            bad.chmod(0o777)
            try:
                for path in (bad / "python", indirect):
                    with self.subTest(path=path), self.assertRaises(A.PolicyError):
                        with A.producer_executable([str(path)]):
                            self.fail("writable alias ancestry accepted")
            finally:
                bad.chmod(0o700)
            loop = root / "cycle"
            loop.symlink_to("cycle")
            with self.assertRaises(A.PolicyError):
                with A.producer_executable([str(loop)]):
                    self.fail("cyclic alias accepted")
            with A.producer_executable([str(alias)]) as fd:
                expected = os.fstat(fd)
                alias.unlink()
                alias.symlink_to("/usr/bin/printf")
                self.assertTrue(os.path.samestat(expected, os.fstat(fd)))
                self.assertFalse(os.path.samestat(expected, alias.stat()))

    def test_output_parent_descriptor_rejects_symlink_and_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            out = root / "new.age"
            with A.private_output_parent(out) as fd:
                self.assertTrue(os.path.samestat(os.fstat(fd), root.stat()))
            self.assertFalse(out.exists())
            existing = root / "existing.age"
            existing.write_bytes(b"preserve")
            with self.assertRaises(A.PolicyError):
                with A.private_output_parent(existing):
                    self.fail("existing output accepted")
            self.assertEqual(existing.read_bytes(), b"preserve")
            sub = root / "child"
            sub.mkdir(mode=0o700)
            alias = root / "alias"
            alias.symlink_to(sub, target_is_directory=True)
            with self.assertRaises(A.PolicyError):
                with A.private_output_parent(alias / "bad.age"):
                    self.fail("symlink output parent accepted")
            self.assertFalse((sub / "bad.age").exists())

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
