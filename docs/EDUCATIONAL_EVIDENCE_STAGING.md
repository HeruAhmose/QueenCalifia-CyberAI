# Offline educational evidence staging

This optional, dependency-free CLI evaluates **explicitly typed, single-valued educational evidence** in a disposable memory view. It does not connect to a database, fetch URLs, perform inference, alter learning/model weights, approve memory, or enable a production route. No existing QC service or workflow calls it. It is deliberately separate from operational offline evolution and identity-proposal promotion.

Use fictional or non-sensitive, independently checked educational records. The example is fictional. Do not submit passwords, credentials, owner-specific research, private personal data or sensitive material. A successful command means only that a *caller-pinned staging bundle* was validated and evaluated, not that the underlying assertions are true, authenticated or independently approved.

Run the fictional demonstration from the repository root:

```sh
python -B scripts/qc_stage_evidence.py --expected-bundle-sha256 60122f76428872b9ceb775739618a6631d65c4566cdd22d68f94ca5fbb2b82a8 --staging-reviewer fictional-staging-review < tests/fixtures/qc_educational_staging_example.json
```

The input must be an explicit `qc.educational-evidence-staging.v1` bundle with `educational_staging_only` scope, exact source register, immutable ledger events, ledger head, revocations and claim. The pin is the SHA-256 of canonical UTF-8 JSON (sorted keys, compact separators, no nonfinite numbers); it must come from a separately trusted reference, not be accepted from the same untrusted bundle. The fixture source ID, source location, observation time, and SHA-256 of the short UTF-8 stored excerpt are bound to typed record evidence. The excerpt hash does not authenticate a remote page or its author; the CLI never fetches it. URL query strings, fragments and embedded credentials are rejected.

A record's separately supplied review assertion is eligible only when its exact digest, review timing, synthetic verification state and caller-allowlisted reviewer match. `fixture_verified` is a simulation of a post-verification boundary, not a verified cryptographic signature, authenticated reviewer or real owner approval. No actual approval status is produced; every result has `promotion_authorized: false`. A relevant pending/untrusted or revoked review cannot establish a confident conclusion.

Current, same-scope, reviewed typed facts are compared at the claim's as-of timestamp. Distinct same-type values for a defined single-valued predicate contradict; competing authoritative staged facts conflict; absence or expiry is insufficient; untrusted, invalid revision or type mismatch yields unknown. A reviewed new revision must reference the exact older digest for the same source and scope. Expiry never revives superseded history. A revocation binds its exact earlier review and as-of timestamp; it creates a disposable evaluation view and never rewrites the original ledger. Original and evaluation-view heads are retained independently.

The stdout-only aggregate identifies selected records by source/record/review digests and reason, not raw source excerpts, URLs, typed values, reviewer names or claim text. The output receipt digest binds the displayed result. On malformed input, inconsistent source binding, mismatched external pin, invalid revocation, or exceeded input cap, the CLI returns a generic blocked result without echoing untrusted data. A staging decision of unknown, conflicting or insufficient is not a crash; it conveys evidence limitations. This utility is not a production qualification or general natural-language reasoning engine.

Offline tests:

```sh
python -B tests/test_educational_evidence_staging.py
```
