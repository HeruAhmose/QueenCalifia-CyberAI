# R14.8 memory persistence hardening — review only

All six edge Compose services declare soft and hard core limits zero;
the runtime systemd unit declares LimitCORE=0:0. CI renders Compose
with synthetic inputs and no actual .env.edge; a separate hosted-only
network-isolated synthetic container verifies effective process limits.
An additional hosted Compose fixture uses the actual Valkey image entrypoint,
non-root identity, tmpfs and loopback-only synthetic server (network none).
It requires a responsive Valkey, Tini PID 1 and its direct server child,
with both soft/hard core limits zero. No live credentials or mounts are used.
Existing containers require separately approved recreation to apply
new limits; restarting alone is insufficient.

guest_crash_policy.py v2 checks only the reviewed policy: literal
core_pattern=/dev/null, core_uses_pid=0, fs.suid_dumpable=0, zero
collector soft/hard limits, and an actual character device with Linux
major/minor 1:3 at /dev/null (no symlink). It rejects the prior ordinary
core filename, pipes, missing fields and substituted device metadata.
The collector's namespace is not a container's namespace; neither
this match nor device inspection proves all crash handlers are off,
absence of historical dumps, or protection from privileged actors.

Operator reports four Apport activation units masked/inactive, interim
policy effective, and guarded live prlimit adjustment verified for Tini
and its Valkey child with unchanged container start and successful mTLS
PING. These are process-lifetime observations, not persistent container
configuration, reboot verification or independent acceptance. Inspect and preserve actual
unit states and configuration before separately approved changes.
Do not deliberately crash live services. Check the device identity
and effective limits within each sensitive process namespace.
No sysctl or Apport changes are installed by this commit.

Physical host paging, historical checkpoint and independent recovery
remain separate gates. Do not remove or apply a Standard checkpoint
without a verified recovery copy, adequate capacity, reviewed disk chain
and controlled merge plan. Operator-reported ACL and PKI/environment
denial do not prove recovery identity or deployed service isolation.
No raw host data, credentials or evidence originals committed.
No host changes or production authorization.
