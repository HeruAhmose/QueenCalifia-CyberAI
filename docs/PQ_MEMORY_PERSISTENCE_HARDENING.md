# R14.6 memory persistence hardening — review only

All six edge Compose services declare soft and hard core limits zero;
the runtime systemd unit declares LimitCORE=0:0. CI renders Compose
with synthetic inputs and no actual .env.edge or container startup.
Existing containers require separately approved recreation to apply
new limits; restarting alone is insufficient.

guest_crash_policy.py observes the collector's limits, literal non-piped
core_pattern=core and fs.suid_dumpable=0. It rejects piped handlers even
if RLIMIT_CORE is zero. A candidate match is not global dump prevention.
Other processes with nonzero limits can still dump. Apport may reset the
pattern on boot or service start. No sysctl or Apport changes installed.

Before guest-wide policy changes preserve existing crash metadata
privately, inspect Apport startup and sysctl precedence, approve loss of
automatic crash collection, document prior settings and rollback, then
verify effective and persistent state. Proposed target is a non-piped
pattern with zero sensitive process limits and fs.suid_dumpable=0.
Do not deliberately crash live services. No historical absence claim.

Physical host paging, historical checkpoint and independent recovery
remain separate gates. Do not remove or apply a Standard checkpoint
without a verified recovery copy, adequate capacity, reviewed disk chain
and controlled merge plan. Operator-reported ACL and PKI/environment
denial do not prove recovery identity or deployed service isolation.
No raw host data, credentials or evidence originals committed.
No host changes or production authorization.
