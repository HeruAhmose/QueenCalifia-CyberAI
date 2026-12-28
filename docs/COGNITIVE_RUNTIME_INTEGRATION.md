# Cognitive runtime integration — staged engineering

The public instructional Twelve is distinct from the registered cognitive runtime roles. The secured conversation route is the actual entry point; selected model state is resolved by the backend, actual inference is reported per response, and unavailable routes or capabilities must be labeled rather than simulated.

## Operational contract

- Model Manager records the requested provider and exact model. The backend exposes requested and resolved configuration, not a claim that the provider actually handled a turn. Conversation results identify the actual engine and fallback behavior. An explicit local-symbolic selection must not silently contact an environment-configured model. Approved local providers remain restricted to exact process-loopback configuration; enabling a Windows host model does not establish guest/container connectivity.
- Approved context is a distinct typed reviewed projection. Legacy user memory and raw persona notes do not automatically become global instructions. A reviewed source-bound fact or static behavior policy can enter the appropriate mode without sharing private user data.
- The registered specialists provide bounded deterministic behavior and typed evidence retrieval. A role marked unavailable is not executing. General-language model qualification and actual integration of trained artifacts remain separate.
- The learning-cycle endpoint generates reviewed proposals rather than changing neural weights. An offline artifact lifecycle must bind model bytes, immutable source manifests and actual evaluated outcomes, with explicit review and rollback. No runtime model is activated solely from metadata, training loss, an imported report or a UI button.
- Readiness remains route/config/recent-bootstrap preflight. Neither public status nor tests authorize sovereign-edge runtime activation.

## API additions

- Authenticated GET /api/training/specialists — role registry and bounded capability status.
- Approved-context endpoints are admin-reviewed; their records are separate from ambient chat or user-specific memories.
- Conversation response metadata distinguishes actual engine, selected/resolved configuration, and fallback, with no URL or secret fields exposed.

## Release boundary

This change is a functional wiring improvement. General AI performance, independent evaluation/100% target and production readiness remain unqualified until evidence establishes them. The existing authorization gate, host recovery, UPS and independent encrypted off-host backup conditions remain intact. Public Pages can publish the UI independently of the dormant edge runtime.

### Reviewed relationship projection (staged, default off)

The previous secured conversation path forwarded numeric observations but never
supplied the relational specialist's `evidence` parameter. That left an otherwise
working graph unreachable. This change adds a bounded public-research/lab
projection, with no default source bundle and no external requests.

An authorized operator may provision an independently reviewed UTF-8 JSON bundle
with schema `qc-reviewed-relations-v1`, exactly one mode (`research` or `lab`),
and up to 128 records. The server configuration pins its exact whole-file SHA-256
using `QC_REVIEWED_RELATION_BUNDLE` (one of the two fixed server-owned paths `data/qc-reviewed-relations.json` or `/var/data/qc-reviewed-relations.json`) and
`QC_REVIEWED_RELATION_SHA256`. Each record binds a record ID, source ID, typed
subject/relation/object, public HTTPS citation, exact bounded source snapshot and
SHA-256, nonempty evidence span offsets, reviewer, UTC review time and expiry,
`approved: true`, and `scope: public_nonpersonal`. Operator/source review remains
an independent responsibility; a hash alone does not establish truth. The bundle
cannot be supplied through chat. No source is fetched by this mechanism.

The existing admin review endpoint independently approves a specific record using
`{"kind":"public_relation","mode":"research","record_id":"...","bundle_sha256":"..."}`.
No request-supplied relationship text or source data is accepted. The existing
revocation endpoint removes a record; previously revoked records do not
automatically reactivate. Bundle bytes, record digests, review digests, scope,
timestamps, uniqueness, graph conflicts and source receipts are rechecked.
Admin reviewable metadata omits source bodies. Numeric and persona projections
remain separate. Missing, changed, expired, or malformed bundle/review data hold.

The existing typed `Evidence path:` chat entry point now feeds the original proof
engine from this projection. The optional private `verify_semantic_proposal`
adapter checks a reader's question-bound typed proposal against the same evidence.
It verifies the *conditional path*, never that its interpretation of the English
question is correct. It is not an activation of an unqualified neural reader,
and does not change the existing 100% model qualification gate.
