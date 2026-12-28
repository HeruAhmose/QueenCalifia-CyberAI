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

### Actual neural-to-proof private research runtime (candidate)

An explicitly enabled, non-production, local runtime can load the original
FP32 FLAN-T5 encoder and trained R14 recurrent semantic decoder, and the
original FP32 DeBERTa encoder with actual R37 contextual attention weights,
from fixed operator-owned paths. Every required artifact is pinned before
loading; no remote-code loading or model-provider fallback occurs in this
route. Configure `QC_NEURAL_RESEARCH_SHADOW=1` and `QC_NEURAL_MODEL_LOCATION=server`
for `/var/data/qc-neural-models`, or the default local `data/qc-neural-models`,
with the exact artifact hierarchy in `neural_models.py`. Install the optional
research requirements only on an isolated, adequately provisioned host.

Existing request safety guards and deterministic arithmetic/typed-evidence
specialists retain precedence. Ordinary research/lab questions mentioning a
unique reviewed entity are passed through actual neural semantic decoding
of reachable one/two-hop paths, independent graph proof verification, and
the actual neural evidence reader over exact source spans for each edge.
The source bodies are never exposed in the reply. Missing/ambiguous/expired
review data and revised/revoked records hold; model output cannot approve
facts. Other modes and unrelated questions retain existing behavior.

The result is deliberately a **conditional** proposal in the private
research route, with `proof_verified=false` for an unqualified question
interpretation, even when the graph path and source evidence are established.
No research output is automatically promoted. The actual neural interpreter
remains unqualified for general use until independently evaluated. Research
mode cannot be enabled in production by this hook.

The optional `QC_NEURAL_RESEARCH_DECODER=R38` selects the actual
schema-adapted research decoder with an independently pinned artifact
SHA-256. R14 remains the unchanged rollback option. Neither is qualified
for production activation; model identities on research receipts distinguish
the actual loaded decoder and source reader.

Public Wikidata entity aliases can optionally be supplied in the pinned
bundle with `subject_identity` (QID), `subject_aliases` (bounded exact
strings), and `alias_evidence_sha256` (the actual independently reviewed
official entity snapshot hash). The canonical source URL must match that
QID exactly. The existing exact bundle pin and admin review bind the alias
metadata. The neural route resolves an exact alias to the canonical subject;
conflicting aliases hold rather than guessing. It still supplies no
unreviewed facts and does not issue a production answer.

Source-bound canonical titles and reviewed aliases now match complete contiguous
Unicode word tokens, rather than substring guesses, so harmless punctuation
(e.g. quotes in a book title) does not defeat identity matching. Conflicting
normalized labels still hold, and control characters, markup and query
delimiter characters are excluded from graph entity labels. Where the
official source provides only a verified English alias and no English display
label, its stable public entity identifier and reviewed alias binding remain
required; the model cannot invent a name.

### R39 compositional research runtime

The optional R39 research configuration loads the exact R38 and R37 artifacts
and a separately pinned 6,152-parameter FP32 phrase classifier. The scoped
compiler recognizes explicitly nested relationship phrases and explicit
references to the previous result, evaluates each phrase independently, and
executes the resulting ordered program. It does not shorten an unavailable
program or replace a predicted relation with a conveniently available fact.
Unrecognized syntax follows the original R38 path. This cautious scope is not
a general natural-language parser.

Use `QC_NEURAL_RESEARCH_DECODER=R39` with the existing private-only shadow
runtime and the separately supplied, hash-pinned artifact in
`r39/R39-phrase-head.safetensors` under the fixed model directory. The
production denial remains unchanged. No model is downloaded by the service,
and no unqualified semantic result is released as verified.

The R38 scorer also reuses identical recurrent path-prefix states within one
request, preserving FP32 output exactly in the matched research replay. This
is distinct from the autoregressive transformer KV cache. A reviewed path's
existence and independent verification still do not establish a correct
interpretation. Controlled three-hop proof integration is not general
language qualification.
