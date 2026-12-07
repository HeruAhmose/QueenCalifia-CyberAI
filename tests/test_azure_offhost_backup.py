"""Network-free acceptance tests for Azure off-host backup proof."""
import hashlib
import importlib.util
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

path = Path(__file__).resolve().parents[1] / "scripts/edge/copy-offhost-azure-backup.py"
spec = importlib.util.spec_from_file_location("qc_azure_backup", path)
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)


@pytest.fixture
def archive(tmp_path):
    source = tmp_path / "edge-state-20261207T120000Z.tar.age"
    # Synthetic format marker, not an actual encrypted archive.
    source.write_bytes(b"age-encryption.org/v1\nsynthetic-test-only")
    return source, hashlib.sha256(source.read_bytes()).hexdigest()


def transport(source, calls, *, corrupt=False, missing=False, fail=False):
    def run(args, *, check):
        assert check is True
        calls.append(args)
        assert args[:2] == ["azcopy", "copy"]
        assert "--overwrite=false" in args
        if fail:
            raise subprocess.CalledProcessError(1, args)
        if args[2].startswith("https://"):
            assert "--check-md5=FailIfDifferentOrMissing" in args
            if not missing:
                Path(args[3]).write_bytes(b"corruption" if corrupt else source.read_bytes())
        else:
            assert "--put-md5=true" in args
            assert args[3].startswith("https://testacct.file.core.windows.net/qc-backup/")
    return run


def test_roundtrip(archive, tmp_path):
    source, digest = archive
    calls = []
    result = backup.verify_transfer(source, digest, "testacct", "qc-backup", tmp_path,
                                    run=transport(source, calls))
    assert len(calls) == 2
    assert calls[0][3] == calls[1][2] == result["remote_object"]
    assert result["source_sha256"] == result["downloaded_sha256"] == digest
    assert result["source_size"] == result["downloaded_size"] == source.stat().st_size
    assert result["eligible_for_human_review"]
    assert not result["authorization_modified"]
    assert not result["deployment_ledger_modified"]
    assert not result["restore_verified"]


@pytest.mark.parametrize("account,share", [
    ("https://evil.invalid", "qc-backup"),
    ("testacct", "qc-backup?sig=secret"),
    ("testacct", "../qc-backup"),
    ("testacct", "qc--backup"),
])
def test_invalid_destination(archive, tmp_path, account, share):
    source, digest = archive
    calls = []
    with pytest.raises(ValueError):
        backup.verify_transfer(source, digest, account, share, tmp_path,
                               run=transport(source, calls))
    assert calls == []


def test_source_mismatch_no_upload(archive, tmp_path):
    source, _ = archive
    calls = []
    with pytest.raises(ValueError, match="Source SHA-256"):
        backup.verify_transfer(source, "0" * 64, "testacct", "qc-backup", tmp_path,
                               run=transport(source, calls))
    assert calls == []


def test_plaintext_rejected_even_with_valid_digest(archive, tmp_path):
    source, _ = archive
    source.write_bytes(b"plaintext")
    calls = []
    with pytest.raises(ValueError, match="age-format"):
        backup.verify_transfer(source, backup.sha256(source), "testacct", "qc-backup",
                               tmp_path, run=transport(source, calls))
    assert calls == []


@pytest.mark.parametrize("mode", ["corrupt", "missing"])
def test_bad_readback(archive, tmp_path, mode):
    source, digest = archive
    calls = []
    with pytest.raises(ValueError, match="Read-back"):
        backup.verify_transfer(source, digest, "testacct", "qc-backup", tmp_path,
                               run=transport(source, calls, **{mode: True}))
    assert len(calls) == 2


def test_transfer_failure(archive, tmp_path):
    source, digest = archive
    calls = []
    with pytest.raises(subprocess.CalledProcessError):
        backup.verify_transfer(source, digest, "testacct", "qc-backup", tmp_path,
                               run=transport(source, calls, fail=True))
    assert len(calls) == 1


def test_existing_readback_not_overwritten(archive, tmp_path):
    source, digest = archive
    (tmp_path / "readback.tar.age").write_bytes(b"existing")
    calls = []
    with pytest.raises(ValueError, match="already exists"):
        backup.verify_transfer(source, digest, "testacct", "qc-backup", tmp_path,
                               run=transport(source, calls))
    assert calls == []
    assert (tmp_path / "readback.tar.age").read_bytes() == b"existing"


def test_closed_gate_required():
    with patch.object(backup.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "sudo")) as run:
        with pytest.raises(subprocess.CalledProcessError):
            backup.require_closed()
        assert run.call_count == 1


def test_archive_path_traversal_rejected(tmp_path):
    with patch.object(backup.subprocess, "run") as run:
        with pytest.raises(ValueError):
            backup.stage_source("../edge-state-20261207T120000Z.tar.age", tmp_path)
        run.assert_not_called()
