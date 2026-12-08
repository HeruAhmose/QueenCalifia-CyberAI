# December 2026 disaster recovery evidence dossier

Status: review candidate; not production authorization. Evidence is operator-reported unless explicitly stated otherwise. Private originals remain outside Git.

## Recovery evidence register

| Artifact | SHA-256 |
|---|---|
| December Azure verification | a2191a91856ca3d54e53d26b25156d301042fddf4faae2e15e966b1069c27d29 |
| Encrypted archive and independent readback | 3d2436a8008c1a8d01420eb5a1be73e4105f25079bdde2d763bb4a06f3e150de |
| Isolated Valkey 9.1.4 acceptance | 146481777d5f3ee25de1a971930d84f067f4aeacd92c39cc3708ef03c8ca769b |
| Live queue restart acceptance | a3d058ea5f481873a721fa5101e2f575800a16cd1a1c41545e8d6bd546c9f5d3 |
| Renewed host evidence | 21a7a6941dd52369c8ddea3d332262417e155d2b9454c05a008a88cd941589e9 |
| Renewed cross-host authority | c6fc52b78cc65059ca581eda73480a7962d43555bf5bb5f6f35cb116c2ee61f3 |
| Render disposition verification | 525fe8cb364de1a63367758989c5c242232720237b45f21b24e41402221d0b12 |
| Retained provider correspondence PDF | 5a5423456c1a013c697a0685026a4ff13ce24852b4f43ce17a25934800b05c7e |

## Recovery boundary

The 275441496-byte age archive was uploaded and downloaded over Azure Files HTTPS using Entra authentication. Operator reports matching SHA-256 and size, independent subsequent retrieval, successful decryption and tar inspection. Three Valkey persistence files were selectively recovered into isolated storage. Native RDB and patched multipart AOF checks succeeded. Isolated Valkey 9.1.4 synthetic write/read/restart succeeded; the original logical dataset was empty. Live queue upgrade and restart separately passed. These are not populated business-data, complete VM, bare-metal, or authorized application-stack restoration tests. The archive predates the live 9.1.4 upgrade and does not contain Neon PostgreSQL or the age recovery identity. Prior independent Neon recovery evidence remains in the ledger, not superseded by this test.

## Remaining backup review

Azure HTTPS is independent remote storage, not a mounted filesystem. Retain the original transfer summaries, local manifest and cloud verification JSON; confirm account independence, access restrictions, retention and recovery-key custody. A passphrase-encrypted recovery identity on the same physical Windows host is not independent physical custody. UUID object names and overwrite refusal are not immutable retention. Neither full-host recovery nor RPO/RTO targets have been validated. Do not set the backup gate solely from this dossier.

## Historical-source disposition

Original support correspondence was independently read from the provider email thread: August 24, 2026, human Render support confirmed neither of the two specifically queried services had persistent disks and ephemeral files would be lost. The preceding request explicitly named the historical scanner database path. This supports recovery-unavailable disposition, not verified absence, capture or migration. The retained PDF and verifier hashes were rechecked by the operator. The operator explicitly approved formal disposition only, preserving verified_absent=false, captured=false, production_migration_verified=false and production_authorized=false. The protected ledger candidate records the approval and evidence digests. The disposition does not establish recovery or migration.

## Acceptance and next actions

1. Human review of the Azure transfer summaries, storage access policy and evidence; secure independently stored recovery identity and verify decryption without disclosing credentials.
2. Render disposition approval received; protected ledger and CI reconciliation required.
3. Protected ledger PR and CI must enforce exact evidence references and remaining physical gates.
4. Fresh post-upgrade backup and separately scoped host recovery exercise, with measured RPO/RTO.
5. Physical BIOS power recovery and UPS validation before authorization. No application runtime is authorized by this dossier.

No raw provider correspondence, secrets, cloud access tokens, recovery keys, or private evidence files are committed.
