# R14.5 operational evidence readiness (review-only)

Administrative intake checks four complete gate inventories of explicit
administrator assertions, original SHA-256 pins, fresh scope and exact
commit. Unknown must have null assertion and null digest; negative or
unknown remains review-required. Candidate-reviewable is not a pass.
A reviewer must examine actual private originals and their meaning.

Checkpoint transitions require next sequence, previous checkpoint digest,
old and new root pins, fresh transition and both signatures. The returned
checkpoint must be independently and durably persisted before acceptance.
The caller must bind the new signed governance envelope to state_sha256
and sequence before governed review. This is a pure verification
primitive, not an atomic checkpoint store or revocation distribution
service. Emergency loss of the old key requires separate recovery approval.
No actual keys rotated.

Windows CI exercises the collector on a disposable hosted Windows runner
with a nonexistent VM name and synthetic helper tests. This does not
test actual Hyper-V authority or BitLocker on the operator host.
No raw runner observations are printed in logs.

## Operator action sequence

1. Record current review commit; leave production marker and services
   untouched. Collect read-only Windows/Hyper-V and Linux observations
   in the existing authorized operator context. No swapoff, checkpoint,
   permission edits, credential changes, restart or cutover.
2. Preserve raw bytes privately; hash them, record UTC and actual scope,
   label operator-reported. Never commit raw ACLs, private paths, keys,
   credentials or full scanner exports.
3. Identify a real independent reviewer and governance custodian with
   separate control of signing material and agreed evidence access.
   No second key substitutes for separate people. Do not generate
   operational keys until roles are agreed. Retain independent current
   state/sequence and key pins.
4. Existing authorized security reviewer: list code-scanning analyses,
   preserve analysis ID/ref/commit/tool and obtain the SARIF representation
   using Accept: application/sarif+json. Hash privately; correlate
   github/alertNumber and paths to actual alert instances and analyzed
   commit. Export may be a subset; missing paths do not prove absence.
   If access denied, stop without scope changes. See
   https://docs.github.com/en/rest/code-scanning/code-scanning
5. Pre-issuance observations are preliminary only. Obtain fresh evidence
   after governance issuance; no backdating. Separate merge and
   production decisions remain mandatory.

No live host, Azure, actual keys, repository permissions, prior evidence
or production settings are modified by this increment.
