"""Offline tests for the review-only PostgreSQL logical backup producer."""
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest

PATH = Path(__file__).resolve().parents[1] / "edge/produce-postgres-logical.py"
SPEC = importlib.util.spec_from_file_location("pgproducer", PATH)
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
URL = "postgresql://qc:synthetic%3Apass%5Cword@ep-test.neon.tech/queen?sslmode=require&channel_binding=require"


class ProducerContract(unittest.TestCase):
    def test_password_file_escaping(self):
        params = M.parse_url(URL)
        self.assertEqual(M.pgpass(params), "ep-test.neon.tech:5432:queen:qc:synthetic\\:pass\\\\word\n")

    def test_reject_unsafe_urls(self):
        for value in (
            URL.replace("ep-test", "ep-test-pooler"),
            URL.replace("ep-test.neon.tech", "example.invalid"),
            URL.replace("sslmode=require", "sslmode=disable"),
            URL.replace("channel_binding=require", "channel_binding=prefer"),
            URL + "&sslmode=require",
            URL + "&host=example.invalid",
            URL.replace("synthetic", "bad%0A"),
            URL.replace("/queen?", "/queen%3Dother?"),
        ):
            with self.subTest():
                with self.assertRaises(M.PolicyError):
                    M.parse_url(value)

    def test_no_password_in_args(self):
        params = M.parse_url(URL)
        args = M.build_command(params, "sha256:" + "a" * 64, Path("/dev/shm/test/pgpass"), 1000, 1000)
        joined = " ".join(args)
        self.assertNotIn(params[-1], joined)
        self.assertNotIn(URL, joined)
        for expected in ("--pull never", "PGPASSFILE=/run/qc-pgpass",
                         "PGSSLMODE=verify-full", "PGCHANNELBINDING=require",
                         "default_transaction_read_only=on", "TimeZone=UTC", "DateStyle=ISO,YMD",
                         "extra_float_digits=3", "--format=custom",
                         "--no-password", "--read-only", "unix:///var/run/docker.sock"):
            self.assertIn(expected, joined)
        with self.assertRaises(M.PolicyError):
            M.build_command(params, "postgres:latest", Path("/dev/shm/test/pgpass"), 1000, 1000)

    def test_pgpass_is_private_at_creation_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "pgpass"
            params = M.parse_url(URL)
            old = os.umask(0)
            try:
                M.create_pgpass(path, params)
            finally:
                os.umask(old)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.read_text(), M.pgpass(params))
            with self.assertRaises(FileExistsError):
                M.create_pgpass(path, params)
            victim = path.with_name("victim")
            victim.write_text("preserve")
            path.unlink()
            path.symlink_to(victim)
            with self.assertRaises(FileExistsError):
                M.create_pgpass(path, params)
            self.assertEqual(victim.read_text(), "preserve")

    def test_private_connection_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp).resolve()
            p = d / "connection"
            p.write_text("QC_DATABASE_DIRECT_URL=" + URL + "\n")
            p.chmod(0o600)
            self.assertEqual(M.load_params(p), M.parse_url(URL))
            link = d / "link"
            link.symlink_to(p)
            with self.assertRaises((OSError, M.PolicyError)):
                M.load_params(link)
            p.chmod(0o644)
            with self.assertRaises(M.PolicyError):
                M.load_params(p)
            p.chmod(0o600)
            p.write_text(("QC_DATABASE_DIRECT_URL=" + URL + "\n") * 2)
            with self.assertRaises(M.PolicyError):
                M.load_params(p)


if __name__ == "__main__":
    unittest.main(verbosity=2)
