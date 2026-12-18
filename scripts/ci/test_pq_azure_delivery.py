"""Offline certificate delivery contract; no real credentials or cloud access."""
from datetime import datetime, timezone, timedelta
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid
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

    def test_pinned_storage_observation_and_fail_closed_drift(self):
        now = datetime(2026, 12, 10, tzinfo=timezone.utc)
        self.cfg["allowed_ips"] = ["8.8.8.8"]
        good = {"schema": "qc-azure-storage-observation-v1",
                "account": self.cfg["account"], "share": self.cfg["share"],
                "tenant_id": self.cfg["tenant_id"], "observed_utc": now.isoformat(),
                "shared_key_allowed": False, "anonymous_blob_allowed": False,
                "https_only": True, "minimum_tls": "TLS1_2",
                "public_network_access": "Enabled", "default_action": "Deny",
                "bypass": "None", "virtual_network_rules": [],
                "resource_access_rules": [], "allowed_ips": self.cfg["allowed_ips"]}
        path = self.root / "policy.json"
        pin = self.write(path, json.dumps(good).encode())
        self.assertFalse(M.policy_receipt(path, pin, self.cfg, now)["live_arm_verified"])
        for change in ({"shared_key_allowed": True}, {"default_action": "Allow"},
                       {"allowed_ips": ["1.1.1.1"]}, {"bypass": "AzureServices"},
                       {"virtual_network_rules": ["unapproved"]},
                       {"observed_utc": (now - timedelta(hours=25)).isoformat()},
                       {"observed_utc": (now + timedelta(seconds=1)).isoformat()}):
            with self.subTest(change=change):
                pin = self.write(path, json.dumps({**good, **change}).encode())
                with self.assertRaises(M.PolicyError):
                    M.policy_receipt(path, pin, self.cfg, now)

    def test_transfer_intent_survives_failure_and_no_implicit_retry(self):
        path = self.root / "canary.age"
        pin = self.write(path, b"synthetic")
        staged = {"canary.age": {"path": path, "sha256": pin, "bytes": 9}}
        rec = {"run_id": str(uuid.uuid4()), "archives": {}, "accepted": False}
        calls = []
        def failed(cmd, **kw):
            calls.append(cmd)
            persisted = json.loads((self.root / "journal.json").read_text())
            self.assertEqual(persisted["archives"]["canary.age"]["state"], "upload_intent")
            raise subprocess.CalledProcessError(1, cmd)
        with patch.object(M, "require_closed"):
            with self.assertRaises(subprocess.CalledProcessError):
                M.transfer(self.cfg, {}, staged, self.root, rec, run=failed,
                           persist=lambda: M.journal(self.root, rec), names=("canary.age",))
        self.assertEqual(len(calls), 1)
        self.assertFalse(json.loads((self.root / "journal.json").read_text())["accepted"])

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
                rec = {"run_id": str(uuid.uuid4()), "archives": {}}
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

    def test_private_path_walk_never_resolves_untrusted_input(self):
        target = self.root / "target"
        target.mkdir(mode=0o700)
        credential = target / "credential"
        self.write(credential, b"synthetic")
        directory_link = self.root / "directory-link"
        directory_link.symlink_to(target, target_is_directory=True)
        file_link = target / "file-link"
        file_link.symlink_to(credential)
        traversal = target / ".." / "target"
        with patch.object(Path, "resolve", side_effect=AssertionError("unsafe path resolution")):
            self.assertEqual(M.directory(target), target)
            self.assertEqual(M.private_file(credential, 4096), b"synthetic")
            for path in (directory_link, traversal, Path("relative"), self.root / "absent"):
                with self.subTest(directory=path), self.assertRaises(M.PolicyError):
                    M.directory(path)
            for path in (directory_link / "credential", file_link, traversal / "credential",
                         Path("relative"), target / "absent", target):
                with self.subTest(file=path), self.assertRaises(M.PolicyError):
                    M.private_file(path, 4096)
            target.chmod(0o777)
            try:
                with self.assertRaises(M.PolicyError):
                    M.directory(target)
                with self.assertRaises(M.PolicyError):
                    M.private_file(credential, 4096)
            finally:
                target.chmod(0o700)

    def test_operational_live_delivery_denied_before_config(self):
        argv = ["delivery", "--config", "unused", "--capture", "unused",
                "--capture-manifest-sha256", "0"*64, "--evidence-root", "unused",
                "--storage-policy", "unused", "--storage-policy-sha256", "0"*64, "--deliver"]
        with patch.object(sys, "argv", argv), patch.object(M, "config") as cfg, \
                patch.object(M, "transfer") as transfer:
            with self.assertRaises(SystemExit) as stopped:
                M.main()
            self.assertEqual(stopped.exception.code, 2)
            cfg.assert_not_called()
            transfer.assert_not_called()

    def test_journal_relative_publication_and_final_nonreplacement(self):
        victim = self.root / "victim"
        self.write(victim, b"preserve")
        journal = self.root / "journal.json"
        journal.symlink_to(victim)
        M.journal(self.root, {"accepted": False})
        self.assertFalse(journal.is_symlink())
        self.assertEqual(victim.read_bytes(), b"preserve")
        self.assertEqual(json.loads(journal.read_text()), {"accepted": False})
        final = self.root / "verification.json"
        final.symlink_to(victim)
        with self.assertRaises(FileExistsError):
            M.persist_record(self.root, {"accepted": True}, final=True)
        self.assertTrue(final.is_symlink())
        self.assertEqual(victim.read_bytes(), b"preserve")
        final.unlink()
        sha = M.persist_record(self.root, {"accepted": False}, final=True)
        self.assertEqual(sha, hashlib.sha256(final.read_bytes()).hexdigest())
        with self.assertRaises(FileExistsError):
            M.persist_record(self.root, {"accepted": True}, final=True)
        self.assertEqual(sha, hashlib.sha256(final.read_bytes()).hexdigest())
        self.assertEqual(list(self.root.glob(".journal-*")), [])

    def test_transfer_preflight_rejects_path_uuid_pin_and_readback_collision(self):
        path = self.root / "canary.age"
        pin = self.write(path, b"synthetic")
        good = {"path": path, "sha256": pin, "bytes": 9}
        rec = {"run_id": str(uuid.uuid4()), "archives": {}}
        for row, run_id in (({**good, "path": self.root / "outside.age"}, rec["run_id"]),
                            ({**good, "sha256": "0"*64}, rec["run_id"]),
                            (good, "../escape")):
            with self.subTest(row=row, run_id=run_id):
                with patch.object(M, "require_closed"), patch.object(M.subprocess, "run") as run:
                    with self.assertRaises(M.PolicyError):
                        M.transfer(self.cfg, {}, {"canary.age": row}, self.root,
                                   {**rec, "run_id": run_id}, run=run, names=("canary.age",))
                    run.assert_not_called()
        back = self.root / "readback-canary.age"
        back.symlink_to(path)
        with patch.object(M, "require_closed"), patch.object(M.subprocess, "run") as run:
            with self.assertRaises(M.PolicyError):
                M.transfer(self.cfg, {}, {"canary.age": good}, self.root, rec,
                           run=run, names=("canary.age",))
            run.assert_not_called()

    def test_gate_rechecked_before_readback(self):
        path = self.root / "canary.age"
        pin = self.write(path, b"synthetic")
        staged = {"canary.age": {"path": path, "sha256": pin, "bytes": 9}}
        rec = {"run_id": str(uuid.uuid4()), "archives": {}}
        with patch.object(M, "require_closed", side_effect=[None, M.PolicyError("closed gate check failed")]), \
                patch.object(M.subprocess, "run") as run:
            with self.assertRaises(M.PolicyError):
                M.transfer(self.cfg, {}, staged, self.root, rec, run=run, names=("canary.age",))
            self.assertEqual(run.call_count, 1)
            self.assertFalse(rec["archives"]["canary.age"]["readback_verified"])

    def test_live_scope_is_exact_synthetic_share(self):
        M.require_live_scope({"share": M.CANARY_SHARE}, True)
        for cfg, synthetic in (({"share": M.CANARY_SHARE}, False),
                               ({"share": "operational-backups"}, True),
                               ({}, True)):
            with self.assertRaises(M.PolicyError):
                M.require_live_scope(cfg, synthetic)

    def test_descriptor_relative_private_child_and_cleanup(self):
        fd = M.adapter.resources.open_trusted_directory(self.root, readable=True)
        try:
            child = M.create_private_child(fd, self.root, "delivery-")
            self.assertEqual(child.parent, self.root)
            self.assertEqual(child.stat().st_mode & 0o777, 0o700)
            with self.assertRaises(M.PolicyError):
                M.create_private_child(fd, self.root, "../escape")
            with M.private_work_directory(child) as work:
                victim = child / "preserved"
                victim.write_bytes(b"preserve")
                (work / "link").symlink_to(victim)
            self.assertFalse(work.exists())
            self.assertEqual(victim.read_bytes(), b"preserve")
        finally:
            os.close(fd)

    def test_reject_noncanonical_endpoint_and_duplicate_json(self):
        for account, share in (("abc/path", "share"), ("abc", "a--b"), ("abc", "abc?sig=x")):
            with self.assertRaises(M.PolicyError):
                M.endpoint(account, share)
        with self.assertRaises(M.PolicyError):
            M.unique_json(b'{"schema":"a","schema":"b"}')


if __name__ == "__main__":
    unittest.main(verbosity=2)
