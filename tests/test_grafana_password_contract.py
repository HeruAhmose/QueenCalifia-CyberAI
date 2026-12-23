"""Offline, synthetic-only configuration regressions; no network or Grafana server."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from smoketest import provisioned_smoketest as smoke

ROOT = Path(__file__).resolve().parents[1]
STRONG = "synthetic-fixture-only-password-123"
BAD = (None, "", "too-short", " " * 24)


class BoundaryReached(Exception):
    pass


class GrafanaPasswordContract(unittest.TestCase):
    def test_compose_and_sample_have_no_password_defaults(self):
        config = (ROOT / "docker-compose.yml").read_text()
        self.assertIn("GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_ADMIN_PASSWORD:-}", config)
        self.assertIn("GRAFANA_PASS: ${GRAFANA_ADMIN_PASSWORD:-}", config)
        self.assertIn("\nGRAFANA_ADMIN_PASSWORD=\n", (ROOT / ".env.example").read_text())

    @unittest.skipIf(os.name == "nt", "requires a POSIX shell")
    def test_grafana_rejects_before_provisioning(self):
        for password in BAD:
            with self.subTest(kind="unset" if password is None else "invalid"):
                with tempfile.TemporaryDirectory() as tmp:
                    dst = Path(tmp) / "never-created"
                    env = {"PATH": "/usr/bin:/bin", "QC_ENTRYPOINT_NO_EXEC": "1",
                           "QC_GRAFANA_PROVISIONING_DST": str(dst)}
                    if password is not None:
                        env["GF_SECURITY_ADMIN_PASSWORD"] = password
                    result = subprocess.run(
                        ["/bin/sh", str(ROOT / "grafana/entrypoint.sh")], env=env,
                        capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("GF_SECURITY_ADMIN_PASSWORD", result.stderr)
                    self.assertFalse(dst.exists())
                    self.assertFalse(result.stdout)

    @unittest.skipIf(os.name == "nt", "requires a POSIX shell")
    def test_grafana_provisioning_accepts_fixture_without_storing_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src, dst = base / "src", base / "dst"
            src.mkdir()
            env = {"PATH": "/usr/bin:/bin", "QC_ENTRYPOINT_NO_EXEC": "1",
                   "QC_GRAFANA_PROVISIONING_SRC": str(src),
                   "QC_GRAFANA_PROVISIONING_DST": str(dst),
                   "GF_SECURITY_ADMIN_PASSWORD": STRONG,
                   "QC_ALERT_WEBHOOK_URL": "http://example.invalid/webhook",
                   "QC_ALERT_WEBHOOK_BEARER_TOKEN": "synthetic-bearer-fixture"}
            result = subprocess.run(
                ["/bin/sh", str(ROOT / "grafana/entrypoint.sh")], env=env,
                capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            rendered = (dst / "alerting/qc-contactpoints-webhook.yaml").read_text()
            self.assertIn("$QC_ALERT_WEBHOOK_BEARER_TOKEN", rendered)
            self.assertNotIn(STRONG, rendered)
            self.assertNotIn(env["QC_ALERT_WEBHOOK_BEARER_TOKEN"], rendered)

    @unittest.skipIf(os.name == "nt", "requires a POSIX shell")
    def test_shell_smoketest_rejects_before_network(self):
        for password in BAD:
            with self.subTest(kind="unset" if password is None else "invalid"):
                with tempfile.TemporaryDirectory() as tmp:
                    env = {"PATH": tmp, "QC_ALERT_WEBHOOK_BEARER_TOKEN": "synthetic"}
                    if password is not None:
                        env["GRAFANA_PASS"] = password
                    result = subprocess.run(
                        ["/bin/sh", str(ROOT / "smoketest/run.sh")], env=env,
                        capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("GRAFANA_PASS", result.stderr)
                    self.assertFalse(result.stdout)

    def test_python_smoketest_rejects_without_network(self):
        for password in BAD:
            with self.subTest(kind="unset" if password is None else "invalid"):
                env = {} if password is None else {"GRAFANA_PASS": password}
                with patch.dict(os.environ, env, clear=True), \
                     patch.object(smoke, "wait_for_grafana_health") as boundary:
                    with self.assertRaisesRegex(SystemExit, "GRAFANA_PASS"):
                        smoke.main()
                    boundary.assert_not_called()

    def test_python_smoketest_accepts_fixture_at_mocked_boundary(self):
        env = {"GRAFANA_PASS": STRONG, "QC_ALERT_WEBHOOK_BEARER_TOKEN": "synthetic",
               "QC_ALERT_WEBHOOK_URL": "http://webhook-receiver:8080/webhook"}
        with patch.dict(os.environ, env, clear=True), \
             patch.object(smoke, "wait_for_grafana_health", side_effect=BoundaryReached) as boundary:
            with self.assertRaises(BoundaryReached):
                smoke.main()
            boundary.assert_called_once()


if __name__ == "__main__":
    unittest.main()
