"""The backup scripts must refuse keys and age versions that are not quantum-safe.

Runs the real scripts with stand-ins for age, tar and docker. No real key or data is used.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BACKUPS = ("scripts/edge/backup-host-state.sh", "scripts/edge/backup-postgres.sh", "scripts/oci/backup-postgres.sh")
RESTORES = ("scripts/edge/restore-postgres.sh", "scripts/oci/restore-postgres.sh")
SAFE, CLASSIC = "age1pq1qqqsafe", "age1qqqclassic"

# Writes the kind of lock named in KINDS, like a real age file: text header, then other bytes.
AGE = r"""#!/bin/bash
[ "$1" = --version ] && { echo "${AGE_VERSION-v1.4.0}"; exit; }
echo "$* pqc=$AGE_PQC_REQUIRED" >> "$CALLS"
[ "$1" = -d ] && { echo restored; exit; }
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
{ echo age-encryption.org/v1; for k in ${KINDS-mlkem768x25519}; do echo "-> $k abc"; echo Ym9keQ; done; echo "--- mac"; printf '\xff\x00\n-> X25519 in the body\n'; cat; } > "$out"
"""
SOURCE = '#!/bin/bash\necho "$0" >> "$CALLS"\ncase "$*" in *psql*) echo 0;; *) echo data;; esac\n'


@unittest.skipIf(os.name == "nt" or not shutil.which("bash"), "needs bash on Linux")
class QuantumSafeBackups(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.at = Path(folder.name)
        for name in ("app", "evidence", "valkey", "pki", "backups", "bin"):
            (self.at / name).mkdir()
        for name, text in (("age", AGE), ("tar", SOURCE), ("docker", SOURCE)):
            (self.at / "bin" / name).write_text(text)
            (self.at / "bin" / name).chmod(0o755)
        self.keys, self.calls = self.at / "recipients.txt", self.at / "calls"

    def run_script(self, script, *args, keys=SAFE + "\n", **env):
        self.keys.write_bytes(keys.encode())
        self.calls.write_text("")
        direct = "postgresql://u@db.invalid/x?sslmode=require"
        return subprocess.run(["bash", str(ROOT / script), *args], capture_output=True, text=True, timeout=30, env={
            "PATH": f"{self.at / 'bin'}:{os.environ['PATH']}", "CALLS": str(self.calls), "QC_EDGE_STATE_ROOT": str(self.at),
            "QC_OCI_STATE_ROOT": str(self.at), "QC_BACKUP_AGE_RECIPIENTS_FILE": str(self.keys), "QC_DATABASE_DIRECT_URL": direct,
            "QC_AGE_BIN": str(self.at / "bin/age"), **env})

    def saved(self):
        return sorted(p.name for p in (self.at / "backups").iterdir())

    def test_a_quantum_safe_key_is_used(self):
        for script in BACKUPS:
            for keys in (SAFE, f"# note\r\n\r\n{SAFE}\r\n{SAFE}2\r\n"):
                with self.subTest(script=script, keys=keys):
                    for old in (self.at / "backups").iterdir():
                        old.unlink()
                    done = self.run_script(script, keys=keys)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    archive, manifest = self.saved()
                    self.assertEqual(manifest, archive + ".sha256")
                    self.assertTrue((self.at / "backups" / archive).read_bytes().endswith(b"data\n"))
                    self.assertIn("pqc=YES", self.calls.read_text())

    def test_other_keys_and_old_programs_stop_before_any_data_is_read(self):
        cases = [({"keys": k}, "refusing backup") for k in (CLASSIC, f"{SAFE}\n{CLASSIC}\n", "", "# only a note\n", "ssh-ed25519 AAAA", f" {SAFE}", f"{SAFE} {CLASSIC}")]
        cases += [({"AGE_VERSION": v}, "refusing backup") for v in ("1.2.1", "v1.2.1", "v0.9.0", "(devel)", "")]
        cases += [({"QC_AGE_BIN": "/missing/age"}, "not installed")]
        for script in BACKUPS:
            for given, reason in cases:
                with self.subTest(script=script, given=given):
                    done = self.run_script(script, **given)
                    self.assertEqual(done.returncode, 2)
                    self.assertIn(reason, done.stderr)
                    self.assertEqual((self.saved(), self.calls.read_text()), ([], ""))

    def test_newer_programs_are_accepted(self):
        for version in ("v1.3.0", "1.10.2", "v2.0.0"):
            with self.subTest(version=version):
                self.assertEqual(self.run_script(BACKUPS[0], AGE_VERSION=version).returncode, 0)

    def test_a_file_locked_any_other_way_is_deleted(self):
        for script in BACKUPS:
            for kinds in ("X25519", "mlkem768x25519 X25519", "scrypt", ""):
                with self.subTest(script=script, kinds=kinds):
                    done = self.run_script(script, KINDS=kinds)
                    self.assertNotEqual(done.returncode, 0)
                    self.assertIn("not quantum-safe", done.stderr)
                    self.assertEqual(self.saved(), [])

    def test_restores_still_open_older_backups(self):
        backup, identity = self.at / "old.dump.age", self.at / "identity"
        backup.write_text("x")
        identity.write_text("x")
        digest = subprocess.run(["sha256sum", str(backup)], capture_output=True, text=True, check=True).stdout
        (self.at / "old.dump.age.sha256").write_text(digest)
        for script in RESTORES:
            with self.subTest(script=script):
                done = self.run_script(script, str(backup), AGE_VERSION="1.2.1", QC_BACKUP_AGE_IDENTITY_FILE=str(identity),
                                       QC_RESTORE_DATABASE_URL="postgresql://u@other.invalid/x?sslmode=require")
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn(f"-d -i {identity} {backup}", self.calls.read_text())


if __name__ == "__main__":
    unittest.main()
