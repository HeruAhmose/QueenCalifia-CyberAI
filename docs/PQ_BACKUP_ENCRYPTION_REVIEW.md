# Post-quantum backup encryption review candidate

Status: additive review only. No active recipient, timer, service, cloud policy,
readiness ledger or production authorization changes are made by this candidate.

## Operator-reported acceptance, December 9, 2026

The operator reported four hybrid archive migrations, four Azure ciphertext
read-backs and four USB-identity plaintext equality checks. The protected
v1.4.0 toolchain subsequently passed its unprivileged public-recipient-only
encryption and exclusive-hybrid inspection probe. These reports are bounded to
the tested artifacts, not independent verification of the private evidence.

| Private manifest reference | SHA-256 |
|---|---|
| Migration | a0716dec23837b076d83879fb9cff0ac465ba2a8775860494720fe1e033985b4 |
| Cloud read-back | 52b78004c4b6fac5088d6ad0123632a9917a33ab50b273a76858b107dfb13f3e |
| USB recovery | 0b986937f88a7cb6678e30e6f5b445967935bb16bd4f0091b562fa974c8059c9 |
| Protected staging | 410ceb0a31f9f4abe6b9d0494f39171a0f3a0ab9dce512c5136a4b3683ec3f46 |

Keep private originals outside Git. Legacy identity and ciphertext remain
recoverable and must not be retired on the basis of this record.

## Candidate interface

`scripts/edge/encrypt-backup-pq.py` accepts an absolute output filename in a
private, account-owned 0700 directory, followed by an absolute executable and
arguments for a trusted local backup producer. It refuses root execution.
The producer must stream a complete backup to stdout, return nonzero on any
failure, and never receive secrets via argv. The adapter validates the staged
root-owned toolchain and local stage metadata, enforces AGE_PQC_REQUIRED=YES,
checks exclusive native hybrid recipient encryption, checks both subprocess
exit codes, and publishes ciphertext using a no-overwrite hard link.

The stage metadata is a local root trust anchor, not an independently signed
release manifest. CI checks the published release SHA-256; independent Sigsum
verification remains pending. No private key is needed for encryption.
Example with synthetic input only:

```sh
umask 077
work=$(mktemp -d)
python3 scripts/edge/encrypt-backup-pq.py --output "$work/test.age" -- /usr/bin/printf '%s' QC-PQ-CANDIDATE
```

This does not establish source snapshot consistency, archive completeness,
database recovery, cloud retention, measured RPO/RTO or independent physical
custody. Do not substitute it into a production job until the producer contract,
credential handling, scheduling, monitoring, rollback and actual backup
recovery are reviewed. Existing backup and restore scripts are unchanged.
Separate follow-up work must address host/Valkey consistency, PostgreSQL
credentials and snapshot boundaries, Azure unattended identity and retention,
and mandatory check promotion. The prior physical and production gates remain
closed. Re-encryption does not retroactively protect previously obtained
classical ciphertext.
