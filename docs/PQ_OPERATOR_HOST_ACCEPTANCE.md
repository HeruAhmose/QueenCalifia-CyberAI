# Sovereign Edge operator acceptance and isolated host reconstruction

**Status: review-only runbook.** No source restart, recipient cutover, production
authorization, cloud policy changes, new privileged grants or automatic swap
changes are authorized by this document.

## A. Close the live producer gap

Use a detached, clean worktree at the reviewed exact PR commit. Use the
existing reviewed psycopg 3.3.4 environment, existing operator sudo context,
the already-staged protected age toolchain, its accepted stage/recipient
SHA-256 digests, and explicitly supplied locally available image IDs.
Do not fetch mutable production image tags or source the secret env file.

Run `scripts/edge/accept-pq-host-candidates.py` with the exact commit,
`--stage-sha256`, `--recipient-sha256`, `--env-file`, `--expected-neon-host`,
`--pg-image` and `--valkey-image`. Default mode is preflight: checks clean
source, intended Neon authority, local image IDs, root-owned encryption
metadata, guest resource policy, source health and absent authorization marker.
It reads Valkey INFO but does not connect to Neon or capture an archive.

Only after preflight passes, repeat with `--capture`. The two captures
are sequential and use the actual review-branch wrappers. No restore
connection is created. New ciphertexts and the private verification report
go to a unique account-owned local directory. Existing backups stay intact.
The initial operational limits are deliberately conservative: 64 MiB per
ciphertext, 64 MiB Valkey scratch, 128 MiB maximum observed source Valkey
used_memory, minimum 1 GiB guest memory headroom, 2 GiB free candidate
disk, bounded client memory/CPU/PIDs and capture deadlines. If a limit fails,
stop and review; do not silently expand it. Capture success means candidate
creation, not isolated restoration, cloud durability or production approval.

The report records a short baseline and post-capture observation plus
one-second guest resource samples during capture summarized as available
memory floor, guest CPU busy fraction, load and swap/OOM counter deltas.
Valkey INFO observations include source memory, fork and persistence fields.
These are whole-guest observations, not exclusive per-job attribution,
long-term workload measurements or remote Neon CPU/latency measurements.
Provider control-plane state and available usage/monitoring data must be
reviewed separately; a compute-unit configuration is not measured usage.

## B. Plaintext memory boundary

Sensitive Linux producers and the PostgreSQL bundle verifier now refuse
active guest swap and insufficient headroom. Scratch capacity is checked
before capture; the verifier rechecks during decryption and before release.
Ordinary process core dumps are limited and disposable containers have
bounded memory and combined memory/swap settings. Only disposable CI VMs
may change their swap settings as part of testing. Never use swapoff on an
operational host merely to satisfy a test.

Zero guest swap does not prove the Windows physical host or hypervisor
never persists guest memory. Review Hyper-V checkpoint type, existing
checkpoints, automatic checkpoint settings, dynamic memory, saved-state
policy and storage protection on the physical host. Standard checkpoints
capture memory; do not create any checkpoints or saved states during the
sensitive exercise. Review guest/host crash-dump and hibernation policies,
host disk encryption and recovery scratch access. No claim of physical
memory confidentiality is made by the guest verifier. If protection
requirements cannot be met, use a separately approved recovery environment.

## C. Actual candidate recovery, separate from capture

Keep the candidate ciphertext hash manifest and source evidence. Authenticate
the PostgreSQL bundle with the accepted encrypted identity only at a local
passphrase prompt. Use the format-aware verifier; never send a ZIP directly
to the legacy restore script. Restore into a fresh, explicitly isolated
PostgreSQL instance with no live endpoint credentials, and compare the
public manifest. Authenticate the Valkey candidate, run the native RDB
validator and restore into a separate offline instance. Record native
integrity, restored values/counts as applicable, exact evidence digest,
elapsed time, cleanup and unchanged original service identity. Keep
recovery keys out of unattended encryption jobs and public Git.

## D. Full guest reconstruction gate

The previous host tar is a scoped state archive, predates the queue upgrade,
and is not a bootable VM image. Hybrid re-encryption does not refresh its
recovery point. A successful database restore is not a full host restore.

1. Record the physical Hyper-V host and guest inventory: OS build/ISO digest,
   VM generation, virtual disk layout and available capacity, firmware and
   security settings, virtual NIC isolation, guest package/image versions,
   exact source commit, service/unit dependencies, state directory inventory,
   ownership and ACL/xattr requirements. Private configuration and secrets
   remain encrypted; do not commit them. Verify adequate RAM and disk to
   run a second VM without starving the existing guest.
2. Define an explicit source consistency boundary. Use native PostgreSQL
   exported snapshots, Valkey native RDB, SQLite native backup or a verified
   quiescent copy, and consistent application/PKI/evidence file capture.
   A live AOF directory tar or metadata scan alone is not an application
   consistency guarantee. Capture fresh post-upgrade host evidence. Any
   required quiescence, checkpoint, filesystem snapshot or source downtime
   requires separate operator approval and a documented rollback.
3. Create a separate recovery VM from a verified installation medium and
   new virtual disk. No existing VHDX, production mounts, live PostgreSQL
   credentials or production network adapters. Keep external egress disabled
   for restoration and synthetic service verification; transfer verified
   installer/images/artifacts through approved offline media. Do not start
   cloned production services or reuse a production tunnel token.
4. Verify artifact digests before restoration. Restore filesystem metadata
   and native database artifacts into the isolated guest, validate exact
   ownership/ACL/xattr expectations and PKI trust boundaries, reconstruct
   dependency versions and source commit, verify services using isolated
   synthetic test configuration. Keep authorization marker absent. Require
   no unexpected external connections; do not connect the test stack to
   the live Neon or Valkey authority.
5. Record UTC start, recovery point timestamps, restoration milestones,
   integrity and service checks, resource measurements, elapsed recovery
   time and all missing components. Compare with separately approved RPO
   and RTO targets. A measured exercise does not establish a guarantee
   under different workloads or failure modes.
6. Preserve an evidence manifest, then shut down and isolate the recovery
   VM. Do not delete original archives, change active recipients or promote
   readiness gates. Physical replacement-host recovery and BIOS/UPS remain
   distinct from a second VM on the same physical machine.

Acceptance requires actual observations for all these stages. No full
guest/physical-host recovery, no complete RPO/RTO acceptance and no
production activation is asserted by this runbook.


## R14.2 — Independent authority and evidence boundary

Repository tests establish code behavior, not deployed host configuration.
Historical December evidence (operator-reported) includes bounded Windows
observation, guest preflight, encrypted USB identity copy and successful
archive recovery; it does not establish current independent custody or
physical-host memory confidentiality. Do not replay R9–R13 or rotate keys
solely to satisfy this review. No new local exercise is authorized.

| Gate | Required observation (private originals; sanitized disposition only in Git) |
|---|---|
| CodeQL | Exact reviewed commit, scanner alert instance, source-to-sink path and rule, independent disposition; unavailable traces remain open. |
| Recovery media | Identified offline media, filesystem and mount options, identity ownership/ACL and access check, independent custodian, encrypted identity digest; do not expose private key or passphrase. |
| Delivery account | Actual UID/GID, supplementary groups, effective sudo grants, Docker socket access, recovery-key and database-credential access denial, service unit effective identity, capability and writable-path review. |
| Producer authority | Actual invocation ACLs, trusted executable and script provenance, permitted caller, privilege boundary; arbitrary producer argv intentionally supports a trusted local operator, not a delegated dispatcher. |
| Filesystem administration | Ancestor owner/mode/ACL and mount namespace control on actual selected roots, privileged access inventory and change review. Root and same UID are in the existing trust domain. |
| Host memory | Current BitLocker and protected storage observation, host paging/hibernation/dump policy, Hyper-V checkpoint/saved-state settings and existing checkpoints, guest no-swap and core policy, independent review; never infer absence of host memory persistence from guest state. |
| Immutable retention | Separate independently controlled retention authority and verified retention policy, not collision rejection, hash matching or an Azure Files role description. |

For every observation bind UTC, reviewed commit, observed platform/scope,
private evidence SHA-256, acquisition method, reviewer and explicit
limitations. A hash is not independent attestation. Unknown or stale
observations remain open. Do not commit raw ACL inventories, credentials,
identity files, private paths or host-specific identifiers. No gate is
closed by this checklist alone.

The disposable PostgreSQL CI fixture now binds the name to the hosted
workflow run and attempt, verifies the Docker run label, checks loopback-only
port mapping and uses the inspected immutable container ID for exec. This
is a consistency check inside the trusted runner, not independent remote
attestation. The Azure review CLI requires the isolated synthetic canary
share for live requests; operational transfer is still denied. Evidence
children are allocated relative to validated private directory descriptors.
No live host or Azure actions were performed by this review increment.
