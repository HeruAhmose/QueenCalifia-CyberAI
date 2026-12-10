# Persistent edge memory hardening — review and maintenance boundary

This isolated change is derived from the tested R14.8 configuration and
tests in PR #210. It does not import its backup, encryption, evidence
governance or authorization changes. It is not permission to deploy.
The Hyper-V candidate is not the final bare-metal production host.

## Approval prerequisites

1. Require the exact reviewed commit on protected main, successful required
   checks, review of scanner findings and a separately approved maintenance
   window. No merge or operational approval is implied by CI.
2. Confirm the installed checkout is clean and identify its commit and
   configuration hashes. Review the entire installed-to-target delta; if
   unrelated changes are present, stop and review the deployment method.
3. Recheck absence of the authorization marker (including a dangling symlink),
   running container inventory, Docker project/service labels, effective
   guest crash policy, both live process limits, free memory/disk and absence
   of conflicting maintenance/backup/restore operations. No new checkpoint
   or saved state. Do not assume previous observations are still current.
4. Recheck the approved encrypted recovery artifact against its pinned
   digest, restoration evidence, current keyspace and persistence status.
   Approve the recovery point explicitly; if data changed or its suitability
   is unknown, establish a fresh verified recovery point using the reviewed
   capture/isolated recovery procedure. A hash alone is not a restore test.
5. Record exact active image ID, local tag mapping, current Compose project,
   container ID/start time, mount source/destination/mode and public certificate
   fingerprints. Preserve old reviewed configuration and unit hashes and
   actual service metadata in private recovery custody. Do not export the
   entire Docker inspect object or rendered environment to chat/Git.
   Verify the locally available image and its immutable ID before any
   operation; do not pull a mutable tag or substitute an image.

## Approved maintenance sequence (not an execution script)

After separate approval, stage reviewed source without changing secrets,
   mounted PKI, storage contents, unrelated units or application runtime.
   Install only the reviewed unit change via the authorized host procedure
   and reload systemd without starting the authorized runtime. Keep the
   existing fail-closed state; do not reset failures merely to hide them.

Render the reviewed Compose configuration privately using the existing
   deployment context, explicitly selecting the observed project and
   verified local image. Compare the complete Valkey service definition
   with live metadata and the preserved prior configuration. Refuse image,
   mount, identity, port, network or authorization drift. Do not log rendered
   configuration: it may contain credentials.

Only after those checks and approval, recreate the Valkey service alone
   with no dependencies, no build and pull policy never. Do not run a full
   stack up/down, remove volumes, prune images, restore over live data,
   generate new PKI or create/modify the production marker. Existing
   containers do not acquire new ulimits just by restarting. The action
   may briefly interrupt the queue. Confirm the precise operator commands
   against actual deployment paths before executing; this document is not
   a generic copy/paste deployment script.

## Verification and rollback

Check same immutable image, expected mounts and private queue, no host
   ports, no other application containers running, healthy Valkey, mTLS
   health/API/worker clients, rejection of TLS without a client certificate
   and rejection of plaintext. Compare aggregate keyspace and AOF status
   with the approved baseline. Check both Tini and actual Valkey server
   soft/hard limits directly in their process namespace and verify Docker
   configured core limits. Confirm the runtime unit hard/soft limits and
   marker absence. No live destructive crash tests.

If any acceptance check fails, stop further work, preserve logs privately,
   and do not activate application services. Use the preserved approved
   configuration and same local image for a separately authorized
   Valkey-only rollback if necessary; never apply a checkpoint or overwrite
   persistence files automatically. Recheck authentication, persistence and
   isolation. Reapply the separately approved live process-limit control
   if rollback removes it; guest sysctl and Apport policy stay unchanged.
   If data integrity is uncertain, halt and invoke reviewed recovery rather
   than improvising a live restore.

After deployment is accepted, separately approve a graceful guest reboot
   and repeat effective sysctl, masks, namespace device identity, both
   process limits, queue and marker checks. Confirm host policy separately.
   A reboot is not a power-loss test or full-host reconstruction. Historical
   checkpoint disposition, off-host recovery, original scanner traces and
   independent operational acceptance remain separate open gates.
