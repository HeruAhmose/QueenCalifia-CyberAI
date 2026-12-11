# R14.4 — independent governance (review-only)

The R14.3 evaluator is a lower-level signature/receipt verifier. The new
review entrypoint evidence_governance.review is mandatory for governed
acceptance; do not treat direct R14.3 calls as governed operational reviews.

An independent governance custodian must verify the real identities and
independence of operators/reviewers, confirm control of their public keys,
assign least-privilege gate roles and custody obligations, and retain an
independently distributed current governance-state digest and monotonic
sequence. Use separate root signing custody, offline keys where practical,
and documented revocation/rotation and emergency suspension procedures.
No real custodian, root key, role grants, registry or operational signature
is created by this branch. Do not generate operational keys in CI.

The governance envelope is signed over the R14.3 domain-separated canonical
JSON payload with a distinct schema, and includes the exact registry and
historical-index digests, commit, unique assessment scope, issuance and
expiration, active/cancelled status, sequence and revoked public-key hashes.
The verifier requires independently supplied root digest, current state
digest and exact sequence. It rejects expired or inactive issuance,
wrong signatures/pins, revoked actor keys, governance/actor key reuse and
observations predating issuance. The 24-hour state lifetime is an initial
conservative policy. Revocation can only be as fresh as the independently
distributed latest state. An old signed envelope is not proof of currentness.
External authority must maintain durable sequence and unique scope issuance,
prevent rollback and publish revocations; this code has no such service.
Repeated evaluation within a valid scope is not a new observation.

Historical index is a separate immutable-by-pin input: references identify
previous evidence bytes and preserve operator-reported/repository-tested/
unverified origin. No historical observation is upgraded by sharing its hash
with a new receipt. New receipts are bound to the fresh assessment. The
evaluation emits a packet digest and historical index digest for reconciliation
without editing the source history. No existing records are rewritten.
This validates index bytes and signed assertions, not original historical
artifact bytes or semantic accuracy. Physical observations, governance
currentness, human independence, trusted time and actual custody are external.
Each receipt additionally requires a distinct registered operator
countersignature over its full signed receipt digest and exact governance
state digest. The operator acknowledges the reviewer-signed receipt, not
a separately authenticated raw capture event. Changed state requires fresh
countersignatures; human independence and original capture provenance
remain external. Countersignatures do not prove physical truth.

No production or merge authorization is emitted. Synthetic tests use
disposable keys and evidence only. No live host, cloud or account changes.

The initial historical reference index is docs/evidence/december-2026-historical-index.json.
Its seven hashes are verified in CI against the existing
scripts/ci/recovery_evidence_contract.py ledger without changing that file.
This is a selected reference set, not exhaustive evidence inventory.
All seven origins remain operator-reported. Governance must independently
pin the index before issuing an assessment. No historical original bytes
were accessed or reclassified by this reference consistency test.
