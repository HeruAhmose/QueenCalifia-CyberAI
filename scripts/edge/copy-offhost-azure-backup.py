#!/usr/bin/env python3
"""Operator-initiated Azure Files read-back proof; never authorizes production."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

BACKUPS = Path("/srv/queen-califia/backups")
MARKER = Path("/srv/queen-califia/app/cutover/SOVEREIGN_EDGE_RUNTIME_AUTHORIZED")
ARCHIVE = re.compile(r"edge-state-\d{8}T\d{6}Z\.tar\.age")
DIGEST = re.compile(r"[0-9a-f]{64}")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def endpoint(account: str, share: str) -> str:
    if not re.fullmatch(r"[a-z0-9]{3,24}", account):
        raise ValueError("Invalid Azure storage account")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,61})[a-z0-9]", share) or "--" in share:
        raise ValueError("Invalid Azure file share")
    return f"https://{account}.file.core.windows.net/{share}"


def require_closed() -> None:
    subprocess.run(["sudo", "test", "!", "-e", str(MARKER)], check=True)
    subprocess.run(["sudo", "test", "!", "-L", str(MARKER)], check=True)


def stage_source(name: str, work: Path) -> tuple[Path, str]:
    if not ARCHIVE.fullmatch(name):
        raise ValueError("Expected canonical encrypted host-state archive basename")
    # Select a canonical entry from the trusted backup directory. The CLI name
    # is an equality selector, never a component of a local filesystem path.
    subprocess.run(["sudo", "test", "-d", str(BACKUPS)], check=True)
    subprocess.run(["sudo", "test", "!", "-L", str(BACKUPS)], check=True)
    entries = subprocess.check_output(
        ["sudo", "find", str(BACKUPS), "-maxdepth", "1", "-type", "f",
         "-name", "edge-state-*.tar.age", "-printf", "%f\\0"], text=True
    ).split("\0")
    selected = next((entry for entry in entries
                     if ARCHIVE.fullmatch(entry) and entry == name), None)
    if selected is None:
        raise ValueError("Archive not found in canonical backup directory")
    source = BACKUPS / selected
    manifest = BACKUPS / (selected + ".sha256")
    for path in (source, manifest):
        subprocess.run(["sudo", "test", "-f", str(path)], check=True)
        subprocess.run(["sudo", "test", "!", "-L", str(path)], check=True)
    fields = subprocess.check_output(["sudo", "cat", str(manifest)], text=True).split()
    if len(fields) != 2 or not DIGEST.fullmatch(fields[0]):
        raise ValueError("Invalid source manifest")
    if fields[1] not in (name, str(source)):
        raise ValueError("Manifest names a different archive")
    staged = work / "source.tar.age"
    with staged.open("xb") as stream:
        subprocess.run(["sudo", "cat", str(source)], stdout=stream, check=True)
    return staged, fields[0]


def verify_transfer(source: Path, expected: str, account: str, share: str,
                    work: Path, *, archive_name: str, run=subprocess.run) -> dict:
    base = endpoint(account, share)
    if not ARCHIVE.fullmatch(archive_name) or not DIGEST.fullmatch(expected):
        raise ValueError("Invalid archive name or digest")
    if source.is_symlink() or not source.is_file():
        raise ValueError("Source must be a regular file")
    with source.open("rb") as stream:
        if stream.readline(64) != b"age-encryption.org/v1\n":
            raise ValueError("Not a binary age-format archive")
    if sha256(source) != expected:
        raise ValueError("Source SHA-256 mismatch")
    size = source.stat().st_size
    remote = f"{base}/{uuid.uuid4()}-{archive_name}"
    downloaded = work / "readback.tar.age"
    if downloaded.exists() or downloaded.is_symlink():
        raise ValueError("Read-back destination already exists")
    run(["azcopy", "copy", str(source), remote,
         "--overwrite=false", "--put-md5=true"], check=True)
    run(["azcopy", "copy", remote, str(downloaded),
         "--overwrite=false", "--check-md5=FailIfDifferentOrMissing"], check=True)
    if downloaded.is_symlink() or not downloaded.is_file():
        raise ValueError("Read-back file missing or not regular")
    actual = sha256(downloaded)
    if downloaded.stat().st_size != size or actual != expected or sha256(source) != expected:
        raise ValueError("Read-back size or SHA-256 mismatch")
    return {
        "schema": "queen-califia-azure-offhost-backup-evidence-v1",
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_archive": archive_name,
        "remote_object": remote,
        "source_sha256": expected,
        "downloaded_sha256": actual,
        "source_size": size,
        "downloaded_size": downloaded.stat().st_size,
        "source_download_hash_equal": True,
        "transport": "HTTPS",
        "authentication": "Microsoft Entra ID device login",
        "overwrite_requested": False,
        "restore_verified": False,
        "eligible_for_human_review": True,
        "authorization_modified": False,
        "deployment_ledger_modified": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, help="Canonical encrypted archive basename")
    parser.add_argument("--account", required=True)
    parser.add_argument("--share", required=True)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("Run as the authenticated unprivileged operator, not root")
    os.umask(0o077)
    if not shutil.which("azcopy"):
        parser.error("AzCopy must be installed")
    endpoint(args.account, args.share)
    if not ARCHIVE.fullmatch(args.archive):
        parser.error("Invalid archive basename")
    if os.environ.get("AZCOPY_AUTO_LOGIN_TYPE", "").upper() != "DEVICE":
        parser.error("Set AZCOPY_AUTO_LOGIN_TYPE=DEVICE for interactive Entra login")
    if not os.environ.get("AZCOPY_TENANT_ID"):
        parser.error("Set AZCOPY_TENANT_ID to your Azure directory")
    require_closed()
    evidence_dir = Path(tempfile.mkdtemp(prefix="qc-cloud-evidence-", dir=Path.home()))
    with tempfile.TemporaryDirectory(prefix="transfer-", dir=evidence_dir) as tmp:
        work = Path(tmp)
        source, expected = stage_source(args.archive, work)
        evidence = verify_transfer(source, expected, args.account, args.share, work,
                                   archive_name=args.archive)
        require_closed()
        path = evidence_dir / "verification.json"
        with path.open("x", encoding="utf-8") as stream:
            json.dump(evidence, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
    print("QC_AZURE_BACKUP_PROOF=PASS")
    print(f"QC_AZURE_BACKUP_EVIDENCE={path}")
    print(f"QC_AZURE_BACKUP_EVIDENCE_SHA256={sha256(path)}")
    print("QC_AZURE_BACKUP_LEDGER_UPDATED=NO")
    print("QC_AZURE_BACKUP_AUTHORIZATION_UPDATED=NO")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
