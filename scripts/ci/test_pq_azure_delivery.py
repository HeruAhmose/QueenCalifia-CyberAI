"""Offline certificate delivery contract; no real credentials or cloud access."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

P = Path(__file__).resolve().parents[1] / "edge/deliver-pq-candidates-azure.py"
SPEC = importlib.util.spec_from_file_location("delivery", P)
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class DeliveryContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.root.chmod(0o700)
        self.cfg = {"account": "syntheticaccount", "share": "synthetic-share",
                    "azcopy_path": "/synthetic/azcopy", "tenant_id": "synthetic-tenant",
                    "application_id": "synthetic-app", "certificate_path": "/synthetic/cert.pfx"}

    def write(self, path, raw):
        path.write_bytes(raw)
        path.chmod(0o600)
        return hashlib.sha256(raw).hexdigest()

    def test_certificate_environment_does_not_inherit_other_credentials(self):
        with patch.dict(os.environ, {"AZCOPY_SPA_CLIENT_SECRET": "unwanted",
                                    "AZURE_STORAGE_KEY": "unwanted",
                                    "HTTPS_PROXY": "unwanted"}):
            env = M.credential_env(self.cfg, "synthetic-password", self.root)
        self.assertEqual(env["AZCOPY_AUTO_LOGIN_TYPE"], "SPN")
        self.assertEqual(env["AZCOPY_SPA_CERT_PASSWORD"], "synthetic-password")
        self.assertNotIn("AZCOPY_SPA_CLIENT_SECRET", env)
        self.assertNotIn("AZURE_STORAGE_KEY", env)
        self.assertNotIn("HTTPS_PROXY", env)
        self.assertNotEqual(env["HOME"], os.environ.get("HOME"))

    def test_manifest_binding_and_no_path_escape(self):
        source = self.root / "source"
        work = self.root / "work"
        source.mkdir(mode=0o700)
        work.mkdir(mode=0o700)
        captures = {}
        sums = {}
        for name in M.NAMES:
            raw = b"synthetic:" + name.encode()
            sha = self.write(source / name, raw)
            sums[name] = sha
            captures[name[:-4]] = {"accepted": True, "ciphertext_sha256": sha,
                                   "ciphertext_bytes": len(raw)}
        report = {"schema": "queen-califia-operator-candidate-capture-v1",
                  "accepted": True, "production_configuration_changed": False,
                  "active_recipient_changed": False, "captures": captures}
        sums["verification.json"] = self.write(source / "verification.json", json.dumps(report).encode())
        body = "".join(f"{v}  {k}\n" for k,v in sums.items()).encode()
        pin = self.write(source / "SHA256SUMS", body)
        result = subprocess.CompletedProcess([], 0, stdout='synthetic inspection')
        with patch.object(M.subprocess, "run", return_value=result), patch.object(M.adapter, "exclusive_hybrid", return_value=True):
            _, staged = M.stage_capture(source, pin, work, {})
        self.assertEqual(set(staged), set(M.NAMES))
        with self.assertRaises(M.PolicyError):
            M.stage_capture(source, "0"*64, work, {})
        bad = self.write(source / "SHA256SUMS", body + b"0"*64 + b"  ../escape\n")
        with self.assertRaises(M.PolicyError):
            M.stage_capture(source, bad, work, {})

    def test_transfer_checks_exact_download_and_no_overwrite(self):
        for corrupt in (False, True):
            with self.subTest(corrupt=corrupt):
                work = Path(tempfile.mkdtemp(dir=self.root))
                staged = {}
                for name in M.NAMES:
                    path = work / name
                    raw = name.encode()
                    staged[name] = {"path": path, "sha256": self.write(path, raw), "bytes": len(raw)}
                rec = {"run_id": "synthetic-id", "archives": {}}
                remote = {}
                calls = []
                def fake(cmd, **kw):
                    calls.append(cmd)
                    self.assertIn("--overwrite=false", cmd)
                    self.assertIs(kw["stdin"], subprocess.DEVNULL)
                    self.assertTrue(kw["check"])
                    if cmd[3].startswith("https://"):
                        remote[cmd[3]] = Path(cmd[2]).read_bytes()
                    else:
                        self.write(Path(cmd[3]), remote[cmd[2]] + (b"x" if corrupt else b""))
                with patch.object(M, "require_closed"):
                    if corrupt:
                        with self.assertRaises(M.PolicyError):
                            M.transfer(self.cfg, {}, staged, work, rec, run=fake)
                        self.assertFalse(rec["archives"]["postgres.age"]["readback_verified"])
                        self.assertEqual(len(calls), 2)
                    else:
                        M.transfer(self.cfg, {}, staged, work, rec, run=fake)
                        self.assertTrue(all(x["readback_verified"] for x in rec["archives"].values()))
                        self.assertEqual(len(calls), 4)

    def test_private_credentials_and_marker_fail_closed(self):
        credential = self.root / "password"
        self.write(credential, b"synthetic")
        credential.chmod(0o400)
        self.assertEqual(M.private_file(credential, 4096, modes=(0o400, 0o600)), b"synthetic")
        credential.chmod(0o644)
        with self.assertRaises(M.PolicyError):
            M.private_file(credential, 4096, modes=(0o400, 0o600))
        marker = self.root / "marker"
        with patch.object(M, "MARKER", marker):
            M.require_closed()
            marker.symlink_to(self.root / "absent")
            with self.assertRaises(M.PolicyError):
                M.require_closed()

    def test_reject_noncanonical_endpoint_and_duplicate_json(self):
        for account, share in (("abc/path", "share"), ("abc", "a--b"), ("abc", "abc?sig=x")):
            with self.assertRaises(M.PolicyError):
                M.endpoint(account, share)
        with self.assertRaises(M.PolicyError):
            M.unique_json(b'{"schema":"a","schema":"b"}')


if __name__ == "__main__":
    unittest.main(verbosity=2)
