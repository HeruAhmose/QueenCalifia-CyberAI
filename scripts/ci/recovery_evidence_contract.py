"""Pin the reviewed December recovery records, not production authorization.

This is an exact ledger consistency check. It does not read or authenticate the
private evidence originals, verify custody, or establish disaster recovery.
"""
from __future__ import annotations

import json

EXPECTED_RECOVERY = {'december_recovery_evidence': {'schema': 'queen-califia-azure-offhost-backup-evidence-v1',
                                'verification_sha256': 'a2191a91856ca3d54e53d26b25156d301042fddf4faae2e15e966b1069c27d29',
                                'archive_sha256': '3d2436a8008c1a8d01420eb5a1be73e4105f25079bdde2d763bb4a06f3e150de',
                                'archive_bytes': 275441496,
                                'isolated_valkey_restore_transcript_sha256': '146481777d5f3ee25de1a971930d84f067f4aeacd92c39cc3708ef03c8ca769b',
                                'transport': 'azure-files-https',
                                'evidence_origin': 'operator-reported-local-verifier-results',
                                'independent_key_custody_verified': False,
                                'full_host_restore_verified': False,
                                'review_status': 'pending-storage-policy-and-recovery-custody-review',
                                'restricted_oauth_readback': {'evidence_origin': 'operator-reported-local-verifier-results',
                                                              'authentication': 'Microsoft Entra '
                                                                                'ID via Azure CLI',
                                                              'windows_download_job_id': '2883d4d2-c95e-9145-5e19-f26b390d9505',
                                                              'archive_hash_verified': True,
                                                              'archive_size_verified': True,
                                                              'windows_manifest_sha256': '3f2f5628361bd22a2efda1d8c98ddd547fae6186448ae06e3c91d8544be5a985',
                                                              'restricted_edge_verification_sha256': '4b49d204e24cc06f39544f01c90e5024f73a6423e2cc8c31e05b8dd573abc44a',
                                                              'independent_key_custody_verified': False,
                                                              'full_host_restore_verified': False}},
 'local_sqlite_preservation_evidence': {'schema': 'queen-califia-sqlite-offhost-evidence-v1',
                                        'evidence_origin': 'operator-reported-local-verifier-results',
                                        'verified_at_utc': '2026-12-09T17:34:23.3562858Z',
                                        'classification': 'local-present-logically-empty-origin-unverified',
                                        'archive_bytes': 71896,
                                        'archive_sha256': '8835d86f6b0251f3db4815b9993c124939cbcf7695a8c99adac60da3c24af2da',
                                        'windows_manifest_sha256': 'fe604c275ce9d658252b125a35f7bf057e011e00076d842ca0269f71422d8273',
                                        'failed_upload_job_id': 'e3f52960-88cb-2049-673b-0007b763ef72',
                                        'upload_job_id': '28e934a5-202f-d54b-6800-f984f8a6fe22',
                                        'readback_job_id': '3dff4c0b-dac9-8542-7966-11558a25b94b',
                                        'database_count': 2,
                                        'application_table_count': 5,
                                        'logical_record_count': 0,
                                        'source_integrity_verified': True,
                                        'local_decryption_verified': True,
                                        'recovered_content_hashes_verified': True,
                                        'offhost_ciphertext_readback_verified': True,
                                        'manifest_entries_verified': 6,
                                        'independent_key_custody_verified': False,
                                        'historical_origin_verified': False,
                                        'production_migration_verified': False,
                                        'live_restore_performed': False,
                                        'immutable_retention_verified': False}}


def verify_recovery_evidence(backup: dict) -> None:
    """Require exact reviewed records, including JSON value types."""
    for key, expected in EXPECTED_RECOVERY.items():
        actual = backup.get(key)
        if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(
            expected, sort_keys=True, allow_nan=False
        ):
            raise ValueError(f"Reviewed recovery evidence mismatch: {key}")
