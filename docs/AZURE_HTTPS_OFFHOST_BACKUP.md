# Azure Files HTTPS off-host backup proof

Use this complementary operator when SMB port 445 is unavailable. The existing mounted-filesystem operator remains unchanged. The Azure path uses the Azure Files REST endpoint over HTTPS and interactive Entra authentication, not a filesystem mount.

## Prerequisites

- Dedicated private Azure file share, secure transfer required, restricted networking, appropriate file-share-scoped data role.
- Microsoft AzCopy installed and verified from its official distribution; no account key or SAS passed to this operator.
- Canonical root-owned binary age archive and matching SHA-256 manifest in the existing host-state backup directory.
- Verified recovery identity retained separately from the host. A format-header check does not prove correct encryption recipients or decryptability.
- Production runtime authorization marker absent; do not run during a concurrent authorization transition.
- Correct system UTC time; interactive operator present. No unattended scheduling is implemented.

Authenticate as the unprivileged operator. Set AZCOPY_TENANT_ID to the directory containing your share and AZCOPY_AUTO_LOGIN_TYPE=DEVICE. Do not publish device codes or token-bearing logs.

Run python3 scripts/edge/copy-offhost-azure-backup.py --archive ARCHIVE_BASENAME --account ACCOUNT_NAME --share SHARE_NAME, replacing the three uppercase placeholders with actual values. The command uses sudo only to read the canonical source/manifest and check the closed authorization boundary. Never run the whole operator as root.

The operator stages ciphertext into a private temporary directory, checks the archive format marker and SHA-256, uploads to a UUID-prefixed name with overwrite disabled, retrieves the object with strict MD5 checking, and compares SHA-256 and byte count. Success creates a private verification.json in a new qc-cloud-evidence-* directory in the operator's home. Retain that evidence and its reported hash outside the public repository.

A failed transfer can leave a remote object; inspect it manually. The operator never deletes remote data or retries over an existing name. UUID names and overwrite=false are not immutable cloud retention, and a user with write/delete privileges can still modify or delete objects.

## Review boundary

This is independent cloud storage read-back evidence, not a restore test, automatic ledger promotion, or authorization. The reviewer must check actual transfer summaries (one completed transfer and no failures/skips for each direction), source manifest, storage account independence/access policy, evidence hash, timestamp, and freshness. A fresh archive and isolated decryption/restore validation are separate tasks. No production readiness flag is modified.

Run network-free tests with python -m pytest -q tests/test_azure_offhost_backup.py. The ordinary repository pytest CI suite discovers these tests. CI mocks the transport; the live operator must be exercised separately.
