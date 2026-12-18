# Azure certificate delivery provisioning review

Review-only. No identity, RBAC, cloud setting, timer or certificate has been
created by this document. Existing manual backup and recovery remains intact.

## Step 1: administrator inventory, read only

In the existing authorized Azure CLI context, verify tenant and subscription
against the private accepted inventory. Inspect the exact storage account,
file share resource ID and network rules. Confirm HTTPS-only, minimum TLS
1.2 or later, Shared Key disabled, anonymous blob access disabled, enabled
public endpoint with default deny, bypass None, exactly the approved single
IPv4 address and no additional virtual-network or resource-access rules.
Inspect custom-role capability, current assignments (including inherited
scope) and Entra app registration authority. Never export tokens, storage
keys, private credentials or connection strings into evidence. Inspect any
existing matching application by exact object ID; do not reuse an unrelated
app on the basis of its display name.

## Step 2: identity and role design

Create a new single-tenant application and service principal only after
review of administrator authority and existing objects. Generate an
encrypted private certificate locally under separate delivery custody;
register only its public certificate. Use a short initial validity period
(90 days proposed), explicit expiry monitoring and tested renewal overlap.
Do not create a client secret or use the recovery age identity as a TLS
certificate. The delivery account is dedicated, non-root, without Docker
or sudo, DB access or recovery keys. Its read/traverse access to the actual
cutover marker parent must be explicitly reviewed, not granted broadly.

Candidate custom Azure RBAC data actions (from Microsoft documented
privileged file contributor role, omitting delete and modifypermissions):

- Microsoft.Storage/storageAccounts/fileServices/fileshares/files/read
- Microsoft.Storage/storageAccounts/fileServices/fileshares/files/write
- Microsoft.Storage/storageAccounts/fileServices/readFileBackupSemantics/action
- Microsoft.Storage/storageAccounts/fileServices/writeFileBackupSemantics/action

No control-plane Actions, wildcard, delete, ownership or permission-modify
actions. Use the smallest supported assignable scope (resource group or
subscription for definition; exact file share for assignment). This is a
proposed subset, not a tested minimum for AzCopy. Write access may overwrite
objects if a malicious or compromised client ignores the no-overwrite flag.
Backup semantics bypass NTFS ACLs. Verify inherited/other role grants and
service-principal group memberships; absence of delete in this definition
does not deny permissions from other roles. If AzCopy requires more
privileges, stop and review rather than assign a built-in broad role.
No destructive negative tests against existing recovery archives.

## Step 3: pinned observation and config

Administrator ARM observation must be exported privately as a JSON object
with the following schema and field names:
```json
{
  "schema": "qc-azure-storage-observation-v1",
  "account": "exampleaccount",
  "share": "example-share",
  "tenant_id": "00000000-0000-0000-0000-000000000000",
  "observed_utc": "2026-12-10T00:00:00Z",
  "shared_key_allowed": false,
  "anonymous_blob_allowed": false,
  "https_only": true,
  "minimum_tls": "TLS1_2",
  "public_network_access": "Enabled",
  "default_action": "Deny",
  "bypass": "None",
  "virtual_network_rules": [],
  "resource_access_rules": [],
  "allowed_ips": ["8.8.8.8"]
}
```
Example only: never substitute these values for the actual observation.
Pin the receipt SHA-256 from trusted administrator evidence. The delivery
script rejects altered, stale (over 24h), future and mismatched receipts.
It does not query ARM itself; this avoids giving the delivery principal
control-plane privileges but leaves a policy-change window. Automated
independent policy refresh remains a separate gate.

Private delivery config schema qc-azure-delivery-v1 now additionally
requires allowed_ips exactly equal to the independently reviewed route.
The config includes account, share, tenant_id, application_id, azcopy_path,
azcopy_sha256, certificate_path, certificate_sha256, stage_sha256 and
recipient_sha256. Protect owner-only 0600 files and private directories.
Install the reviewed AzCopy binary root-owned under protected ancestors.
Use a protected systemd credential named azcopy-cert-password, not a
shell argument or environment exported from an interactive user session.
AzCopy receives the certificate password in its allowlisted process
environment; same-UID and privileged process inspection remains a risk.

## Step 4: synthetic canary

Run deliver-pq-candidates-azure.py with --canary, --config, --evidence-root,
--storage-policy and --storage-policy-sha256. Omit --capture and
--capture-manifest-sha256 entirely. Default is local preflight only.
Only after effective role and certificate custody review, run the
same command with --deliver inside the dedicated service credential
context. The canary uses unique synthetic ciphertext, no operational
source data or recovery identity. Accept only QC_AZURE_CERTIFICATE_CANARY_READBACK=PASS
plus sealed local journal/report evidence, independently reviewed Azure
audit evidence and unchanged storage settings. Retain canary ciphertext
until an administrator-approved disposition; no automated deletion.

## Step 5: failure reconciliation

journal.json persists each unique remote object name and upload intent
before transfer and read-back intent before download. If a process crashes
or transfer fails, classify that object as unknown until reviewed with
read-only provider evidence. An upload intent is not a proof of successful
upload; even a failed call may have created a remote object. Do not
automatically retry, delete or overwrite. The journal is private local
evidence, not immutable or authenticated off-host. No automated restart or
timer until reconciliation, overlap prevention, independent policy refresh
and alert delivery have been exercised.

References:
https://learn.microsoft.com/en-us/azure/storage/common/storage-use-azcopy-authorize-service-principal
https://learn.microsoft.com/en-us/azure/storage/files/authorize-oauth-rest
https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage


## Operator provisioning correction

For resource-group custom role verification, list by exact role name and
explicit scope, require exactly one result, then retrieve using
`az role definition show --name <role-guid> --scope <resource-group-id>`.
Do not recreate a role because a subsequent query failed. Stop on query
failure, compare the actual data actions and assignable scopes before
publishing verified evidence, and preserve failed evidence separately.
On Windows parse CLI JSON with PowerShell rather than relying on JMESPath
function parentheses passing through the batch launcher.

For systemd inventory use `systemctl --version` and inspect PID 1.
A missing systemd executable in the interactive PATH does not justify
reinstalling systemd. Inspect current directory ACLs before provisioning
the dedicated delivery account. The authorization check only needs
search/traverse access to the actual marker's ancestors and parent,
not directory listing, file contents or write permission. Prefer narrowly
reviewed named-user execute-only ACLs over broad chmod, root-group
membership, sudo access or changing runtime ownership. Verify absence
and presence/dangling-symlink behavior against a separate synthetic
fixture before actual marker-boundary acceptance; never create a
production authorization marker to test the delivery service.


## FileREST review increment

Operator-reported R7 evidence established a 1,736-byte synthetic
hybrid ciphertext create/range/readback cycle on the isolated canary
share. R8 reported successful certificate authentication and canary
retrieval, with HTTP 403 for share metadata and a recovery-share HEAD
negative control. This is bounded evidence, not universal denial,
immutable retention, or evidence of scheduled operational backups.
Administrative removal of the obsolete management-scope assignment
still requires separate confirmation.

The review-only `filerest_multirange.py` core permits UUID synthetic
canary names only, 64 MiB maximum source size and 1–4 MiB ranges.
It requires an injected authenticated request implementation, durable
journal callback, and authorization guard; it has no live CLI or
credential handling. Each request has a separate intent and response
correlation record. Readback checks range length, Content-Range,
transport MD5, SHA-256 and stable ETag. Simulated interruption must
stop without automatic retry. Create File is not atomic create-if-absent;
a pre-create absence observation is not an overwrite guarantee.
A future live integration must bind the request authority, verify
hybrid ciphertext, enforce journal persistence and reconcile uncertain
writes, before any operational delivery or scheduling is authorized.


## Accepted multi-range canary and reconciliation review

The operator subsequently reported removal of the redundant management
assignment and a fresh R8 positive control (HTTP 200), share metadata
negative control (403) and recovery-share HEAD negative control (403).
The scope conclusion remains limited to those tested operations.

The operator's R9 experiment used the exact reviewed multi-range core
at blob `70715b799d259d2eb8081c0894fd2c3da1e6e938`. The synthetic
hybrid ciphertext was 5,245,803 bytes, with two range writes (201)
and two range reads (206); the operator reported exact SHA-256 and
byte-count equality. This is actual reported host execution, not a
simulated transfer. All seven workflows at the R9-reviewed commit
`afd009aa10214003e0a1f929a4982aca66f3aa3f` were independently
observed successful. No operational delivery or timer was authorized.

The new `filerest_reconcile.py` review contract only observes a
pinned synthetic source through HEAD and bounded GET requests. It
distinguishes absent, divergent-size, divergent-content, exact and
unverified observations. It neither retries nor adopts an existing
object. A full-size allocation can contain incomplete content, so a
matching length alone is never sufficient. Stable ETag and per-range
hashes are required for an exact observation. The caller remains
responsible for independent journal and source custody, authenticated
request scoping, timeouts, durable evidence and closed authorization.
Offline simulated interruption and reconciliation do not establish
actual interrupted-transfer recovery. A separate controlled synthetic
failure experiment must demonstrate that boundary before any
operational archive delivery or scheduling.


## Controlled interruption and independent observation

Operator-reported R10 execution audited 17 durable journal snapshots
and six request correlations, then independently observed the complete
5,245,803-byte R9 ciphertext through HEAD (200) and two range GETs (206).
The resulting exact-at-observation state was read-only and did not
authorize a retry. All seven workflows at the R10-reviewed revision
`bd6619b6a8d257e6eefd43ac99fb83a9cbec7e2f` were independently observed
successful.

Operator-reported R11 execution stopped after the first acknowledged
range of a new synthetic two-range file. A separate authenticated
observation returned HEAD 200 and two range GETs 206, but only the first
range matched. Reconciliation correctly classified divergent content,
with backup acceptance and automatic retry both denied. Preserve this
negative control; it is not an operational archive.

The next bounded experiment is abrupt termination of a synthetic
transfer child after receipt of the second HTTP 201 but before its
response is recorded by the durable journal. An independent observation
may find exact content while the journal remains unresolved. This
must not authorize adoption or retry. The injector knows the response;
this is simulated acknowledgement loss with actual child-process
termination, not evidence of a real network outage, whole-service
crash, power loss or full-host recovery. Keep existing positive and
negative controls unchanged, use a fresh synthetic UUID, and retain
all intent and observation evidence. No operational delivery, scheduling
or broader Azure permissions are authorized by these experiments.


## R12 accepted operator evidence and publication review

The operator reported an actual SIGKILL of the synthetic transfer child
after the second Azure range response (201), before durable acknowledgement.
The journal retained one of two range acknowledgements; a separate
read-only observation returned HEAD 200 and two range GETs 206 with both
ranges exact. The experiment passed with backup acceptance, retry and
adoption all denied. This was deliberately injected acknowledgement loss
after a known server response, not a real network outage or host crash.

For publication, Microsoft documents same-share SMB FileREST Rename File
with `x-ms-file-rename-replace-if-exists: false`. The OAuth operation
permission matrix lists file write plus write backup semantics for Rename
File. It also lists those permissions for Delete File and Delete Directory;
therefore omission of a separate explicit file-delete data action is NOT
proof that this OAuth identity cannot delete files. Never infer WORM,
append-only semantics, or universally denied deletion from this role.
References:
- https://learn.microsoft.com/en-us/rest/api/storageservices/rename-file
- https://learn.microsoft.com/en-us/rest/api/storageservices/authorize-with-azure-active-directory
- https://learn.microsoft.com/en-us/rest/api/storageservices/file-service-error-codes

The proposed R13 operator experiment uses two NEW independently generated
synthetic ciphertexts, each with accepted two-range staging delivery, and
a third fresh final name in the isolated canary share. Verify the first
source and destination absence, rename without replacement, verify source
absence and destination integrity, then intentionally attempt a
non-replacing rename of the second source to that newly published name.
Require an explicit destination-exists conflict, not arbitrary failure,
and reverify destination bytes and ETag and the remaining source bytes.
Persist each request intent before issuing it and retain responses and
readback evidence. Do not target existing historical controls. If any
step is uncertain, stop without retry, repair or deletion. This tests
server-enforced non-replacement for that rename request, not protection
against a privileged writer deliberately using another operation.
No operational backup delivery, schedule, permission expansion or vault
access is authorized. The host-specific R13 utility remains outside this
repository pending generic integration and review.


## R13 accepted publication experiment

Operator-reported R13 staged two distinct 5,245,803-byte synthetic
hybrid ciphertexts, each with two successful range writes and two
verified range reads. The first non-replacing rename returned HTTP
200 and the old staging path returned 404. The collision attempt
returned HTTP 409 ResourceAlreadyExists. Subsequent bounded reads
verified the published destination's bytes and unchanged ETag and
the second staging source's bytes. The operator accepted synthetic
delivery only; immutable retention and retry authorization remained
unverified and denied, respectively. All seven workflows at
`ca049e919a01eea0086ece718b4d00712841e3f6` were independently observed
successful.

The review-only `filerest_publication.py` extracts the bounded
publication/collision contract without private deployment identifiers,
credentials, live CLI or operational support. It accepts independently
pinned source streams and uses range digests, a durable-journal
callback, a closed-gate callback and an authenticated request callback.
The caller must independently constrain the HTTPS host and paths,
verify staging acceptance and establish real journal custody. Its
offline tests exercise success, unrelated conflict, timeout, changed
destination ETag, divergent destination bytes, lost staging source,
scope rejection and guard failure. No operational delivery, scheduling
or immutable retention claim follows from this review increment.


## R14 review-only delivery containment increment

The live CLI now refuses operational captures with --deliver before reading
configuration or contacting Azure. Offline candidate validation remains
available. This does not authorize a fresh canary, scheduling or operational
publication. The internal transport contract is still exercised with fake
requests, including the two-archive inventory. Before any transport request,
validate the canonical run UUID, exact staged inventory, ciphertext pins and
unused readback paths. Recheck the closed gate immediately before readback.
Evidence journal replacement and final report non-replacement now use a
validated private directory descriptor and fixed basenames, with file and
directory fsync; neither follows a destination symlink. Readback files must
already satisfy the private-file policy. No chmod of an untrusted readback.
These controls assume a trusted operator, controlled ancestors and dedicated
service UID; they are not a sandbox against a malicious process sharing that
UID, nor proof of immutable retention. R9-R13 host tools and evidence remain
unchanged. All new tests use synthetic local fixtures only.
