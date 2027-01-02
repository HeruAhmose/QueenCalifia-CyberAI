"""Regression coverage for the reviewed recovery ledger contract."""
import copy
import json
from pathlib import Path
import runpy

import pytest

ROOT = Path(__file__).resolve().parents[1]
verify = runpy.run_path(
    str(ROOT / "scripts/ci/recovery_evidence_contract.py")
)["verify_recovery_evidence"]


@pytest.fixture
def backup():
    return json.loads((ROOT / "config/sovereign-edge-deployment-state.json").read_text())["backup"]


def test_reviewed_recovery_records_accepted(backup):
    verify(backup)


@pytest.mark.parametrize("path,value", [
    (("december_recovery_evidence",), None),
    (("local_sqlite_preservation_evidence",), None),
    (("december_recovery_evidence", "archive_sha256"), "a" * 64),
    (("december_recovery_evidence", "restricted_oauth_readback", "archive_hash_verified"), 1),
    (("december_recovery_evidence", "full_host_restore_verified"), True),
    (("local_sqlite_preservation_evidence", "windows_manifest_sha256"), "b" * 64),
    (("local_sqlite_preservation_evidence", "logical_record_count"), False),
    (("local_sqlite_preservation_evidence", "archive_bytes"), 71896.0),
    (("local_sqlite_preservation_evidence", "independent_key_custody_verified"), True),
    (("local_sqlite_preservation_evidence", "production_migration_verified"), True),
    (("local_sqlite_preservation_evidence", "immutable_retention_verified"), True),
    (("local_sqlite_preservation_evidence", "readback_job_id"), "wrong-job"),
    (("local_sqlite_preservation_evidence", "unexpected_claim"), True),
    (("january_2027_offsite_evidence",), None),
    (("january_2027_offsite_evidence", "archive_sha256"), "c" * 64),
    (("january_2027_offsite_evidence", "encryption"), "X25519"),
    (("january_2027_offsite_evidence", "second_computer_decryption", "evidence_origin"), "independently-verified"),
    (("january_2027_offsite_evidence", "recovery_key_custody", "moved_on"), "2027-01-01"),
    (("january_2027_offsite_evidence", "full_host_restore_verified"), True),
    (("january_2027_offsite_evidence", "database_included"), True),
])
def test_altered_recovery_record_rejected(backup, path, value):
    candidate = copy.deepcopy(backup)
    target = candidate
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(ValueError, match="Reviewed recovery evidence mismatch"):
        verify(candidate)
