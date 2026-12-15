"""Offline authority tests; no Docker or external access."""
import copy
import os
from pathlib import Path
import tempfile
import unittest
from pq_ci_scope import runner_scope, check_container, read_disposable_identity
from backup_resource_policy import open_trusted_directory


def validated_scope(env):
    # Consume the scope to exercise actual validation; callers cannot use
    # the yielded descriptor after the context closes.
    with runner_scope(env) as (name, port, fd, run_id):
        return name, port, os.fstat(fd), run_id


class AuthorityContract(unittest.TestCase):
    def test_runner_binding_and_fixture_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fixture = root / "pq-test.123-2"
            fixture.mkdir(mode=0o700)
            good = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                    "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2",
                    "QC_CI_PG_CONTAINER": "qc-snapshot-ci-123-2",
                    "QC_CI_PG_PORT": "54321", "RUNNER_TEMP": str(root),
                    "QC_TEST_DIR": str(fixture)}
            with runner_scope(good) as (name, port, fd, run_id):
                self.assertEqual((name, port, run_id), ("qc-snapshot-ci-123-2", 54321, "123-2"))
                self.assertTrue(os.path.samestat(os.fstat(fd), fixture.stat()))
            with self.assertRaises(OSError):
                os.fstat(fd)
            for bad in ({"RUNNER_ENVIRONMENT": "self-hosted"}, {"GITHUB_ACTIONS": "false"},
                        {"GITHUB_RUN_ATTEMPT": "3"}, {"QC_CI_PG_PORT": "65536"},
                        {"QC_TEST_DIR": str(root)}, {"QC_CI_PG_CONTAINER": "production"}):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    validated_scope({**good, **bad})
            # Reject paths outside the runner root and wrong fixture names
            # before filesystem access (including a nonexistent target).
            stale = root / "pq-test.123-1"
            stale.mkdir(mode=0o700)
            for path in (root / "nested" / "pq-test.123-2",
                         root.parent / "pq-test.123-2",
                         stale, root / "pq-test.124-2",
                         root / "other" / ".." / "pq-test.123-2"):

                with self.subTest(path=path), self.assertRaises(ValueError):
                    validated_scope({**good, "QC_TEST_DIR": str(path)})
            # The exact expected basename must not be accepted as a symlink.
            original = root / "original-fixture"
            fixture.rename(original)
            fixture.symlink_to(original, target_is_directory=True)
            try:
                with self.assertRaises(ValueError):
                    validated_scope(good)
            finally:
                fixture.unlink()
                original.rename(fixture)
            root.chmod(0o777)
            try:
                with self.assertRaises(ValueError):
                    validated_scope(good)
            finally:
                root.chmod(0o700)
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError):
                validated_scope({**good, "RUNNER_TEMP": str(alias),
                              "QC_TEST_DIR": str(alias / fixture.name)})
            nested = root / "ancestor"
            nested.mkdir(mode=0o700)
            inner = nested / "runner"
            inner.mkdir(mode=0o700)
            (inner / fixture.name).mkdir(mode=0o700)
            nested.chmod(0o777)
            try:
                with self.assertRaises(ValueError):
                    validated_scope({**good, "RUNNER_TEMP": str(inner),
                                  "QC_TEST_DIR": str(inner / fixture.name)})
            finally:
                nested.chmod(0o700)
            fixture.chmod(0o755)
            with self.assertRaises(ValueError):
                validated_scope(good)

    def test_disposable_identity_read_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "pq-test.123-2"
            root.mkdir(mode=0o700)
            identity = root / "identity.txt"
            identity.write_bytes(b"synthetic fixture only")
            identity.chmod(0o600)
            fd = open_trusted_directory(root)
            try:
                self.assertEqual(read_disposable_identity(fd), b"synthetic fixture only")
                for mode in (0o644, 0o666):
                    identity.chmod(mode)
                    with self.subTest(mode=mode), self.assertRaises(ValueError):
                        read_disposable_identity(fd)
                identity.chmod(0o600)
                for data in (b"", b"x" * 8193):
                    identity.write_bytes(data)
                    with self.subTest(size=len(data)), self.assertRaises(ValueError):
                        read_disposable_identity(fd)
                identity.unlink()
                other = root / "other"
                other.write_bytes(b"synthetic fixture only")
                other.chmod(0o600)
                identity.symlink_to(other)
                with self.assertRaises(ValueError):
                    read_disposable_identity(fd)
                identity.unlink()
                with self.assertRaises(ValueError):
                    read_disposable_identity(fd)
                other.unlink()
                # The validated descriptor still names the original
                # directory after its pathname is replaced.
                identity.write_bytes(b"original")
                identity.chmod(0o600)
                original = root.with_name("original")
                root.rename(original)
                root.mkdir(mode=0o700)
                (root / "identity.txt").write_bytes(b"replacement")
                (root / "identity.txt").chmod(0o600)
                self.assertEqual(read_disposable_identity(fd), b"original")
                original.chmod(0o755)
                try:
                    with self.assertRaises(ValueError):
                        read_disposable_identity(fd)
                finally:
                    original.chmod(0o700)
            finally:
                os.close(fd)

    def test_container_binding(self):
        good = {"Name": "/qc-snapshot-ci-123-2", "Id": "a"*64, "State": {"Running": True},
                "Config": {"Labels": {"org.queen-califia.ci-run": "123-2"}},
                "HostConfig": {"Privileged": False, "NetworkMode": "bridge"},
                "NetworkSettings": {"Ports": {"5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "54321"}]}}}
        args = ("qc-snapshot-ci-123-2", 54321, "123-2")
        self.assertEqual(check_container([good], *args), "a"*64)
        for key, field, value in (("State", "Running", False),
                                  ("Config", "Labels", {"org.queen-califia.ci-run": "other"}),
                                  ("HostConfig", "Privileged", True),
                                  ("HostConfig", "NetworkMode", "host"),
                                  ("NetworkSettings", "Ports", {"5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "54321"}]})):
            bad = copy.deepcopy(good)
            bad[key][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_container([bad], *args)


if __name__ == "__main__":
    unittest.main(verbosity=2)
