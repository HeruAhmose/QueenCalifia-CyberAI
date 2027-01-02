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
## PostgreSQL logical producer candidate

`scripts/edge/produce-postgres-logical.py` is an opt-in producer for the adapter.
It accepts an absolute canonical owner-controlled 0600 connection file and
an explicitly selected local client image ID. It parses the direct URL without
sourcing the file, requires direct Neon, verify-full TLS and required channel
binding, mounts a temporary 0600 pgpass file from tmpfs, pins the local Docker
socket, forbids image pulls, and streams custom-format dump bytes only. It
uses the existing operator sudo boundary and does not grant new permissions.
The adapter must be used to ensure failed producers cannot publish ciphertext.

Offline tests exercise URL parsing, password escaping, absence of the password
in argv, client image pinning and private connection-file checks. No live
database operation is performed by CI. This single-database logical dump
candidate is not the exported-snapshot public manifest equality procedure
previously demonstrated by the operator. It does not verify all database
objects, non-MVCC sequences, cluster roles, or point-in-time recovery.

The encryption adapter passed actual disposable-key CI at commit
97fda05382e9af68099c38a381e4e2523e10a0fe (run 48429008430), including
overwrite, producer failure, symlink, unsafe output directory, writable
ancestor and recipient tamper rejection. That result does not certify later
commits or the new PostgreSQL producer. The GitHub-hosted runner's /opt was
0777; CI tightened only the ephemeral runner to 0755, without weakening the
adapter's ancestor check.

## Exported snapshot bundle candidate

`scripts/edge/produce-postgres-snapshot.py` retains a read-only repeatable-read
exporter transaction while the dump imports its snapshot. It reuses the
existing public manifest primitives on that same connection. The producer
emits a streaming ZIP (not a standalone pg_restore dump) containing exactly
database.dump, public-manifest.json and capture.json, including the dump
digest/size and manifest digests. The hybrid adapter must wrap this producer:
a failed producer can leave a syntactically valid partial ZIP on stdout, which
must never be treated as accepted recovery evidence.

The producer rejects changed before/after public sequence observations. This
is not an MVCC guarantee for sequences or proof against all concurrent DDL.
The bundle does not cover cluster roles, ACLs, all schema objects or PITR.
It has a 900-second capture deadline and labels its disposable dump container
for scoped cleanup. The adapter now bounds the encryption subprocess and
producer exit waits. These are candidate lifecycle controls; uninterruptible
I/O, daemon failure, process crashes, and complete process-tree cleanup still
need operational review.

Actual CI evidence:
- Run 48430245575, commit 6488e880324ace0d8c7b351c55483fe6c26320b6:
  four offline producer groups and four real disposable PostgreSQL 18 tests
  passed, including a concurrent insert after snapshot export, native
  pg_restore into a separate database, exact public manifest equality,
  sequence drift rejection and invalid dump rejection.
- Run 48430378116, commit f5ea503901f952a325b58b71822f6f52d91d12fb:
  all above groups and real hybrid encryption checks passed again; a sleeping
  producer exceeded the one-second test deadline without publishing a file.

CI uses synthetic local PostgreSQL data and a disposable client image tag.
The deployed direct-Neon TLS/pgpass/Docker wrapper has not been exercised
by these integration tests. Production image ID selection remains explicit. Do not apply the existing
standalone dump restore script to a ZIP bundle.

## Format-aware recovery and native Valkey RDB candidate

`scripts/edge/verify-postgres-snapshot.py` verifies an externally pinned
ciphertext SHA-256, exclusive hybrid recipient format, authenticated
decryption, bounded ZIP member sizes, exact allowed member names, capture
flags and internal dump/manifest bindings. It exposes dump bytes only after
these checks if explicitly requested. It never connects to a database.
Plaintext scratch is anonymous tmpfs, which may be swapped by the OS.
The verifier is not a native dump validator or an isolated restore by itself.
The expected ciphertext digest must come from trusted evidence; a matching
digest and authenticated encryption alone do not establish source provenance.

`scripts/edge/produce-valkey-rdb.py` uses a pinned local image, the live
container's network namespace and existing mTLS health credentials, mounted
individually read-only in a disposable client. It obtains a native RDB using
replication, validates it with valkey-check-rdb, bounds its scratch tmpfs
and capture duration, and compares source runtime identity before/after.
The adapter must reject all failed captures. This is not a copy of live
AOF files, a cross-database transaction, a full workload consistency proof,
or a guarantee of zero source impact. Replication can trigger background
work; production resource impact and job scheduling remain untested.

Actual CI evidence:
- Run 48431389067, commit 30b3109ac599bebd0380a602547b7ef7a75251f6:
  real disposable PostgreSQL snapshot bundle, hybrid encryption, verified
  decryption and native isolated restore with exact public manifest equality.
  Tampered ciphertext was re-pinned to exercise authenticated-decryption
  failure independently of the external digest check; no dump bytes escaped.
- Run 48431665343, commit 7ea2c5f8c923e9bd51e2d96f583c034438f156a3:
  native Valkey 9.1.4 mTLS RDB capture, structural validation, hybrid
  encryption/decryption and populated isolated restore; matching synthetic
  key and count, unchanged source identity, wrong-image rejection and
  disposable capture container cleanup.
- Run 48431800903, commit 65aa6862359716115593cecff7ee56556138e8b4:
  four offline credential-policy groups, four offline bundle-format groups,
  five disposable PostgreSQL integration groups, the Valkey hybrid restore
  contract and the fail-closed encryption contract passed together. The
  format tests reject duplicate or unsafe ZIP members, unexpected compression,
  inconsistent metadata, duplicate JSON keys and size violations. They
  exercise the parser directly, not every possible encrypted malformed input.

These are bounded disposable CI results, not live host producer acceptance.
No production database was contacted. CI uses ephemeral synthetic identities
and local test image tags. The active recipient and original backup/restore
scripts remain unchanged. The direct-Neon exporter/pgpass/Docker wrapper
and production PKI access require separate operator-host validation.

Separate follow-up work must address consistent host-state capture, bounded
operational scheduling and source load, host execution, unattended Azure
delivery, retention, independent physical custody, and mandatory check
promotion. Full host recovery and measured RPO/RTO remain unverified. The prior physical and production gates remain
closed. Re-encryption does not retroactively protect previously obtained
classical ciphertext.


## Operator-host acceptance addendum — December 9, 2026 EST

Evidence origin: operator-reported, hash-verified local capture and restore
reports; private originals remain outside Git. The accepted candidate
source commit was 07ba25ffbf7e5a32812764d0fc14479a121709f3.
All seven exact-commit workflows passed. Dedicated workflow 48438283580
passed Docker JSON capability discovery, 22 Python tests, and real disposable
PostgreSQL and Valkey hybrid recovery exercises.

The actual direct Neon wrapper and actual Sovereign Edge Valkey producer
subsequently passed preflight and sequential monitored capture, followed by
native isolated restoration of both exact ciphertexts. This supersedes the
earlier disposable-only limitation for these specific artifacts and workload.

| Measurement | PostgreSQL | Valkey |
|---|---:|---:|
| Capture duration (s) | 16.023 | 7.006 |
| Isolated restore duration (s) | 14.676 | 18.631 |
| Mean guest CPU during capture (%) | 1.99 | 2.79 |
| Native restore | PASS | PASS |

Baseline and post-capture mean guest CPU were both 0.43 percent. Observed
available guest memory stayed above the 1 GiB policy floor, active guest
swap was absent, and sampled swap/OOM counters did not change. The total
isolated restore exercise took 33.392 seconds including authentication and
verification; it is not a system RTO. PostgreSQL public manifest equality
passed. Valkey native RDB validation, isolated loading and synthetic
write/read/delete passed; actual source snapshot was empty, and independent
per-key source content comparison was not performed. The original Valkey
runtime fingerprint remained unchanged and the production authorization
marker was absent after the restore. Exact artifact hashes, database inventory,
recipient and staging fingerprints, local paths, credentials and raw private
reports are not published by this addendum.

The Windows operator reported BitLocker protection on and future checkpoint
policy changed to ProductionOnly with automatic checkpoints disabled.
Historical Standard checkpoint disposition, host paging/crash/hibernation
risk and physical memory confidentiality remain open. No historical disk
retirement or checkpoint merge is accepted by this record.

The two new operational ciphertexts still require their own off-host
read-back. Previous four-archive preservation does not certify these newer
archives. Unattended delivery, scheduling, immutable retention, independent
physical recovery, remote Neon resource impact, sustained workload impact,
fresh consistent host-state capture, full host recovery, RPO/RTO and active
recipient cutover remain unverified. No production readiness flag is promoted.


## Off-host read-back and unattended delivery candidate

The operator subsequently reported Azure Files OAuth read-back acceptance of
both actual recovered operational archives (2/2), under the existing manual
Azure CLI authentication procedure. The private cloud evidence manifest
and original reports remain outside Git. This is operator-reported
acceptance for these two ciphertexts, not independent inspection of all
cloud job logs. No unattended delivery, immutable retention or recipient
cutover was reported. Earlier four-archive acceptance remains distinct.

`scripts/edge/deliver-pq-candidates-azure.py` is a review-only Linux
certificate service-principal delivery candidate. It requires explicit
private configuration, pinned absolute AzCopy and certificate fingerprints,
the accepted staged toolchain/recipient digests, a pinned capture manifest,
exact accepted archive inventory and exclusive hybrid ciphertext inspection.
No user-session, device-code, SAS, storage-key or client-secret fallback.
Default mode is local preflight only. Explicit --deliver reads a
password-protected certificate's password from a systemd credential file,
uses an isolated AzCopy home and allowlisted environment, uploads unique
names without overwrite, and downloads each object to verify its size and
SHA-256. Private result records distinguish partial upload from verified
read-back. Interrupted processes can leave remote ciphertext; never delete
or overwrite automatically. A local result is not immutable cloud evidence.

Provisioning is a separate approval gate. Use a dedicated non-root delivery
identity, reviewed executable and encrypted certificate storage, a
service-owned private staging area for the ciphertexts and verified capture
report, and a read/traverse-only authorization marker boundary. Do not give
the delivery account Docker, sudo, database credentials or recovery keys.
The script deliberately fails if the actual marker parent cannot be
inspected. It does not create a service account, certificate, Entra app,
RBAC assignment, systemd unit or timer. Configure and test credential
delivery separately. Certificate expiration, renewal, network route,
effective Azure permissions and storage policy need verification before
any live use. The pinned config is operator-controlled, not an independent
signed policy. The candidate verifies accepted capture evidence, not
isolated restore evidence for every future backup. No automatic deletion,
retention enforcement, retry/reconciliation or recurring scheduling exists.

Azure Files OAuth backup-semantics access can bypass filesystem ACLs.
The built-in privileged contributor role includes delete and ACL changes.
Review minimum supported data actions, scope, and effective/inherited
permissions with the Azure administrator; do not assign broad roles simply
to satisfy the prototype. Keep the existing firewall, Shared Key denial and
manual recovery path unchanged. Test the dedicated identity with a separate
approved synthetic canary before real unattended archival acceptance.

References:
- https://learn.microsoft.com/en-us/azure/storage/common/storage-use-azcopy-authorize-service-principal
- https://learn.microsoft.com/en-us/azure/storage/files/authorize-oauth-rest
- https://learn.microsoft.com/en-us/azure/storage/common/storage-ref-azcopy-configuration-settings


## R14.1 descriptor-walk boundary (review only)

Sensitive regular-file opens and private candidate/journal directory opens
now walk each Linux path component using directory descriptors, rejecting
symlinks, foreign owners, group/world-writable ancestors and nonregular
inputs. Root-owned sticky /tmp, /var/tmp and /dev/shm are permitted scratch
ancestors; subsequent components remain subject to ownership and mode checks.
An O_PATH descriptor pins the regular inode before opening it for reading.
The encryption producer interface still accepts trusted operator argv, now
explicitly requiring matching real/effective UID and GID and a non-root UID.
It is not a sandbox and must not be exposed through a privileged wrapper,
remote command interface, or untrusted caller. Root, same-UID processes,
filesystem administrators, mount namespace control and host/hypervisor
memory controls are not independently attested. The recovery media's actual
filesystem ownership and permissions must be reviewed before runtime adoption;
do not weaken policy or change media permissions to make a test pass.
No production or live Azure authorization follows from this change.
