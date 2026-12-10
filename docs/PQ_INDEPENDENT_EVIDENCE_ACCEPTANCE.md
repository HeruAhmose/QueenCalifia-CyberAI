# R14.3 independent evidence acceptance — review only

The existing December recovery ledger and historical operator reports are
unchanged. This contract is a new, offline review mechanism, not a host
collector, production approval workflow or independent custodian.

## Trust model

1. Repository tests establish code behavior only.
2. Operator reports are assertions; a digest establishes byte integrity only.
3. Independent review requires an externally governed registry with separate
   operator and reviewer identities/keys and explicit per-gate authority.
   The registry SHA-256, expected scope, exact reviewed commit and UTC clock
   must be obtained from trusted independent sources, not from the packet.
   Scope must be a fresh governance-issued assessment identifier, not a
   permanent host alias. Each receipt signs the exact registry digest.
   Registry revocation and the unique assessment lifecycle remain external;
   replay within a still-valid assessment is not a new observation.
4. Production and merge authorization are separate decisions; the evaluator
   always returns false for both, including for complete valid receipts.

The evaluator verifies Ed25519 signatures with the fixed local OpenSSL
executable over domain-separated canonical JSON, exact schemas, actor roles
and scope, 24-hour maximum observation age, ordered UTC timestamps,
exact per-gate check inventory and the SHA-256 of every supplied private
original. Negative/unknown results or any declared limitation require review.
Missing gates remain unverified. Duplicate gates, unexpected fields,
registry drift, reused keys, same-actor review, stale/future timestamps,
invalid signatures, context mismatch and missing/altered originals fail
closed. Synthetic receipts are isolated from real mode and cannot set the
all-reviewer-attestations-pass flag. The 24-hour age is a conservative
initial design threshold, not a claim of appropriate operational cadence.

## Interface and acceptance limits

The pure review API is scripts/edge/independent_evidence_contract.py:
evaluate(packet_raw, registry_raw, registry_sha256, originals,
expected_commit=..., expected_scope=..., now=..., synthetic=...).
No operational registry, private key, receipt or original is included.
Originals are supplied as a private mapping of SHA-256 to bytes (16 MiB
maximum per original and 64 MiB total); evidence that exceeds the bound needs a separately
reviewed capture/manifest design. Do not upload private originals or
passphrases to CI, Git, logs or this chat. Do not use the synthetic fixture
keys for actual evidence. The caller must establish the registry pin,
key ownership, independence of people, acquisition authority, clock,
OpenSSL trust and evidence custody outside this module. Distinct actor
identifiers and keys alone do not prove separate people. Signatures bind
assertions, not physical truth; the evaluator has no sensor or host access
and performs no physical observations. It does not validate semantic
adequacy of private evidence; authorized reviewers must do that before
signing. A passing reviewer receipt is not production authorization.
The seven required gate inventories are defined in GATES.

CI generates disposable Ed25519 keys and synthetic originals only, exercises
positive and adversarial cases, and never invokes a physical-host collector.
No change to permissions, Azure settings, host state, historical evidence,
production markers or review authority is authorized by this contract.

The non-synthetic evaluator branch is also exercised with ephemeral fixture
keys to verify that even an all-pass reviewer assertion cannot authorize
merge or production. This is a test of code semantics only, not a real
independent assessment. No test keys are persisted or trusted operationally.
