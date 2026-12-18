# Queen Califia: preauthorization evidence review

**Scope:** Gather review evidence before production authorization. This worksheet does not approve cutover, change runtime or repository flags, exercise scanners or remediation, or authorize access to production data. Use approved maintenance windows and an isolated synthetic rehearsal; keep the production authorization marker closed.

Read the [production readiness gate](PRODUCTION_READINESS_GATE.md) first. The [deployment ledger](../config/sovereign-edge-deployment-state.json) is the current recorded state, not this worksheet.

## Three authorization prerequisites

| Ledger key | Evidence to bring to reviewer | Insufficient on its own |
| --- | --- | --- |
| `host.bios_restore_after_power_loss_verified` | Evidence of the final physical host's configured behavior and observed recovery after a separately approved, supervised power-recovery test. Record the host evidence reference, UTC test window, outcome, and how the runtime was kept closed. | Windows or guest reboot; a firmware screenshot without observed recovery. |
| `host.ups_verified` | Evidence for the UPS actually protecting the final host, with an approved controlled validation of transfer, host continuity, and the configured shutdown/recovery behavior as applicable. Record the date, result and operational limits. | Purchase receipt, battery monitor, or a self-test with no evidence that the host is protected. |
| `backup.off_host_encrypted_copy_verified` | A reviewed off-host encrypted copy using an approved storage mode: matching source and destination integrity evidence, independent storage/access review, and recovery-key custody and restore evidence appropriate to the approved policy. Retain only references and conclusions here. See the [Azure evidence review boundary](AZURE_HTTPS_OFFHOST_BACKUP.md) and [December recovery dossier](DECEMBER_2026_DISASTER_RECOVERY_EVIDENCE.md). | Transfer success or an isolated Valkey subset by itself; a recovery identity kept only on the host; unreviewed storage policy or unverifiable artifact identity. |

Physical exercises are not part of this documentation task. Plan them with the host operator and maintain a recovery path. Do not cut power, reboot the host or change firmware just to gather evidence outside the approved window.

## Recovery evidence reconciliation

- [BW8 operating database restores](https://github.com/HeruAhmose/QueenCalifia-CyberAI/blob/b00840032d84c489d72697b8e33d9df9803e4391/docs/PQ_BACKUP_ENCRYPTION_REVIEW.md#L174-L212) records 2/2 isolated restores on the existing guest. PostgreSQL matched the captured public manifest. Valkey loaded the native snapshot and passed the isolated validation; the source keyspace was empty. This is database recovery evidence, not proof of full-host recovery or recovery time.
- [BW9 Azure verification](https://github.com/HeruAhmose/QueenCalifia-CyberAI/blob/b00840032d84c489d72697b8e33d9df9803e4391/docs/PQ_BACKUP_ENCRYPTION_REVIEW.md#L215-L223) records operator-reported 2/2 encrypted readbacks for those operational database backups. It does not establish unattended delivery, immutable retention, recipient cutover, or independent recovery-key custody. Do not conflate these captures with the older December host archive.
- [USB recovery evidence](https://github.com/HeruAhmose/QueenCalifia-CyberAI/blob/b00840032d84c489d72697b8e33d9df9803e4391/docs/PQ_BACKUP_ENCRYPTION_REVIEW.md#L6-L22) records operator-reported plaintext hash equality for four Azure-retrieved encrypted archives, including the December host-state archive, using the encrypted identity on physical USB media. The USB copy and decryptability are credited. The evidence does not show recovery from a separate trusted computer without relying on the original Windows host, does not establish current offline custody, and does not prove that the recovered host-state archive can rebuild or boot a replacement host. Keep the USB and its passphrase separate and outside Git; use only pass/fail results and non-secret integrity receipts in the review.
- The protected deployment ledger already records PostgreSQL backup/restore and manifest verification. The independent host-state backup review remains open: reconcile the approved off-host artifact, storage and access policy, independent recovery-key custody, and a separately scoped host recovery exercise.

## Current host decision and post-approval health check

The December 17 live management status reported runtime authorization closed. The public endpoint returned the expected dormant tunnel response, not a healthy API. The available local physical-control dossier contained a pre-test baseline, not a completed BIOS or UPS verification. No flags have been changed.

After the three prerequisites pass review and the operator separately authorizes the runtime, use the existing outbound-only tunnel for a single authenticated health/readiness check; do not publish inbound origin ports. Record the tested release, UTC time, expected status, and result without storing credentials or response bodies. This establishes reachability and health only, not scanner, remediation, learning, or full cutover.

## Safe rehearsal before the operator review

In an isolated lab with no live data, no production credentials, no scanning or remediation, and no network actions, record the exact build identifier and evidence for:

1. An expected local health response and denied unauthorized access.
2. One operator-approved fictional teaching session. Verify only that session proposes a memory, an unapproved proposal is not stored as approved, and approved memory is readable after an isolated lab restart. Label this **local operator learning evidence**, not production readiness.
3. A benign recovery validation using a synthetic fixture and an approved isolated copy, keeping source backup and production state intact.
4. Re-run the existing read-only Stage 1 checker in the readiness guide against protected main. A successful CI check that expects a blocked state is evidence that the gate stays closed, not a greenlight to start production.

Do not label the Pages Classroom, synthetic results, powered-off VM smoke, or an image-build check as proof of backend service health.

## Review record (one per gate)

| Field | Record |
| --- | --- |
| Gate identifier | Exact ledger key |
| Evidence scope | Final host, approved independent backup, or isolated rehearsal |
| Evidence freshness | UTC exercise time and reviewed build/revision |
| Artifact identity | Opaque evidence reference plus SHA-256, if applicable |
| Verification and result | Observed outcome and reviewer identity outside the public repo |
| Exclusions and decision | What was not verified; pass, fail, or review pending |

Keep raw logs, recovery identities and keys, credentials, host identifiers, customer data, and private access links outside Git. Check that any shared record contains only the minimum authorized evidence.

**Exit rule:** Missing evidence means leave the gate closed. Satisfying all three rows does not itself authorize the runtime; Stage 1 is a separate human decision. Stage 2 production service evidence, worker operation, state persistence, and cutover remain separate and must not be inferred from this worksheet.
