# R14.4 bounded evidence acquisition — review only

The collectors produce candidate observations, not signed acceptance, and
do not execute in CI against a real host. No output is uploaded automatically.
Use the governance-issued unique scope and reviewed commit, with private
capture custody and an independently reviewed UTC clock. The commit is a
claimed identifier; independently verify the actual checkout. Preserve
stdout bytes and SHA-256 privately, then submit original bytes only to the
authorized review environment. Never commit raw observations.

| Acquisition | What is recorded | What remains unknown |
|---|---|---|
| Linux evidence_observation.py | swap entry count, collector core limits, UID/GID/groups, Docker socket and cutover entry metadata | actual service privileges, ACLs, sudo and credential denial, host memory |
| Windows collect-host-observation.ps1 | BitLocker status, paging configuration/count, hibernation and crash-dump settings, selected VM settings and checkpoint count/type | protected paging volume correlation, past memory persistence, custody |
| Private administrative review | exact deployed unit effective identity, group and capability settings, actual sudo grants, Docker access, recovery/DB key denial, filesystem ACL/mount policy | independent reviewer must observe actual scope |
| Recovery media | offline media identity, ACLs, mount options and encrypted identity hash, independent custody | no collector mounts media or reads key bytes |
| Scanner | externally pinned SARIF source/ordered path locations | analyzed commit, original export provenance, alert-instance mapping and completeness require authorized review |

Linux reads only fixed proc files and metadata, never credential contents.
Windows uses fixed read-only queries in local jobs with 20-second waits,
bounded selected output and unknown on errors; no automatic elevation,
network requests or VM state mutations. No real Windows/Hyper-V execution or
PowerShell integration test has been performed here. The Linux tests use
synthetic observations. Local process/job execution, stdout custody and
platform privileges are still externally controlled. An observed setting
does not imply adequate policy. Missing marker entry is not proof of an
accessible parent or production authorization. A collector's UID is not
the service UID; no impersonation or privilege expansion is authorized.

The SARIF importer consumes bounded JSON bytes (128 KiB maximum per export)
and an external SHA-256 pin, extracts original rule IDs and ordered file/line
locations, never follows URIs, and flags provenance and alert mapping as
unverified. Large exports need a separately reviewed partitioning method.
Do not convert manual source reconstructions into scanner traces. Existing
GitHub access does not expose the code-scanning API; an authenticated browser
read was attempted but not started due to the browser provider's balance.
No traces were recovered. An existing authorized repository security
reviewer may privately export original alert paths or SARIF with exact
analysis/commit identity; no new token scope or elevated grant is required
by this design. No original traces or raw SARIF are included in this branch.

All collection must be separately authorized and read-only. For the service
account and recovery media, this increment intentionally provides a review
contract rather than a credential-access test or a sudo probe. Do not perform
a destructive permission test or attempt to read protected credentials.
Historical records retain their original provenance. No gate is closed by
collector output, an index digest or a synthetic test.
