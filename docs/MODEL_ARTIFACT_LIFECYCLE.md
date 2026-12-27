# Private learning artifact lifecycle

This is the offline lifecycle contract for a future real QC learning service.
It is not a trainer, inference provider, HTTP route, or production authorization
mechanism. The current identity-learning cycle still generates reviewed proposals;
this separate contract must not be reported as neural-model training.

## Stages and boundaries

1. A trusted training integration supplies an already-produced artifact stream,
   its expected SHA-256, immutable version, trainer identity, training-manifest
   digest and parent/source-model digest. The registry hashes the complete
   bytes. It records metadata only; it neither constructs nor loads weights.
2. Freeze a named benchmark suite with independent fit, calibration, test,
   retention, admission and neutral manifest digests. Minimum finite scope:
   80 test cases, 25 retention cases, 20 neutral cases and 40 admitted cases
   from a frozen admission population. Fact precision and recall must use a
   common gold-fact count. Different hashes are required but do not alone prove
   disjointness.
3. An evaluator distinct from the trainer records an immutable evaluation
   receipt bound to the artifact digest, frozen suite digest and evaluation
   evidence digest. Report exact correct/total counts for answer, evidence,
   joint, fact precision, fact recall, retention and neutral tasks. Evidence
   must independently substantiate the source-disjointness attestation and
   actual predictions. The admission threshold is frozen at 0.90.
4. Qualification is computed, not declared: every finite exact metric must
   equal its frozen count, all admitted outcomes must be correct, at least
   the frozen minimum must be admitted, and the Wilson 95% lower confidence
   bound must be at least 0.90. Qualification says nothing about universal
   accuracy or unseen populations. Nothing is selected just because an
   artifact was registered, evaluated, or qualified.
5. An explicit authenticated reviewer, distinct from trainer and evaluator,
   selects a qualified private candidate. The registry rehashes artifact
   bytes, requires an independent approval-evidence digest never used for a
   prior transition, compares the expected current generation, then commits
   the immutable review and pointer in one atomic transaction. Rollback only
   selects a previously reviewed candidate with its original qualified
   receipt, exact reverified bytes, and a fresh explicit approval. There is
   no auto-promotion.
6. Before any later private inference adapter uses an artifact, obtain its
   exact bytes from an authorized immutable store, verify the current
   candidate via verify_selected, and use those same verified bytes.
   A future trusted integration must address authenticated provenance,
   allowlisted artifact formats, safe model loading, operational readiness,
   authorization and rollback before real service activation.

The registry takes a caller-owned dedicated SQLite connection; no path or URL is
accepted for artifacts. This is intentionally not mounted on any active QC
route or backed by the live application database. SQLite immutable-record
triggers and transactional compare-and-swap protect normal caller operations;
they do not protect against a privileged administrator rewriting the database.
Store and protect the database separately under owner-authorized custody.

The APIs expect a trusted integration to authenticate identities, validate
evidence and bind approval evidence to the exact action, target digest and
generation. Strings supplied to this library are not cryptographic credentials
or verified signatures. The registry checks identity separation and immutable
bindings; it cannot independently authenticate evaluators, prove manifest
disjointness, or certify assertions referenced by evidence digests. A live
production deployment must not treat this candidate selector as authorization.

## Offline regression

From the repository root:

    PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p test_model_artifact_lifecycle.py -v

The tests use only synthetic bytes and a disposable SQLite database, block
socket connections, verify digest mismatch, immutable histories, finite
qualification, independent reviewer separation, review replay rejection,
atomic rollback on injected transaction fault, explicit reviewed rollback,
and concurrent CAS. They do not train, load or evaluate a real model.
