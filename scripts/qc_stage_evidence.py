#!/usr/bin/env python3
"""Explicitly offline, educational typed-evidence staging check. No promotion."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import sys
from urllib.parse import urlsplit

if __package__:
    from .qc_evidence_resolver import Ledger, canonical, digest, HEX, nonempty, resolve, ts, verify_receipt
else:
    from qc_evidence_resolver import Ledger, canonical, digest, HEX, nonempty, resolve, ts, verify_receipt

MAX_INPUT = 256 * 1024
SCHEMA = "qc.educational-evidence-staging.v1"
BUNDLE_FIELDS = {"schema", "scope", "source_register", "events", "ledger_head_sha256", "revocations", "claim"}
SOURCE_FIELDS = {"source_id", "source_url", "observed_at", "excerpt", "excerpt_sha256"}
REVOCATION_FIELDS = {"record_id", "review_sha256", "reviewer_id", "revoked_at"}


def strict_json(data: bytes):
    def pairs(values):
        obj = dict(values)
        if len(obj) != len(values):
            raise ValueError("duplicate JSON key")
        return obj

    def constant(_):
        raise ValueError("non-finite JSON value")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def _fingerprint(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def validate_source_register(rows):
    if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
        raise ValueError("source register size")
    sources = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != SOURCE_FIELDS or not nonempty(row["source_id"]):
            raise ValueError("source register shape")
        sid = row["source_id"]
        if sid in sources or not isinstance(row["excerpt"], str) or not 1 <= len(row["excerpt"].encode("utf-8")) <= 2048:
            raise ValueError("source duplicate or excerpt bounds")
        if not _fingerprint(row["excerpt_sha256"]) or sha256(row["excerpt"].encode("utf-8")).hexdigest() != row["excerpt_sha256"]:
            raise ValueError("excerpt hash mismatch")
        # No URL fetch. Reject embedded credentials, query parameters and fragments.
        if not isinstance(row["source_url"], str) or not 1 <= len(row["source_url"]) <= 1024:
            raise ValueError("source locator")
        url = urlsplit(row["source_url"])
        if url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None or url.query or url.fragment:
            raise ValueError("source locator")
        ts(row["observed_at"])
        sources[sid] = row
    return sources


def validate_bundle(bundle, expected_bundle_sha256, staging_reviewers):
    """Verify caller-pinned bytes and evaluate a disposable view, not a trust assertion."""
    if not _fingerprint(expected_bundle_sha256) or digest(bundle) != expected_bundle_sha256:
        raise ValueError("bundle pin mismatch")
    if not isinstance(bundle, dict) or set(bundle) != BUNDLE_FIELDS or bundle["schema"] != SCHEMA or bundle["scope"] != "educational_staging_only":
        raise ValueError("staging bundle scope or shape")
    if not isinstance(staging_reviewers, (list, tuple, set, frozenset)) or not 1 <= len(staging_reviewers) <= 16 or not all(nonempty(x) for x in staging_reviewers):
        raise ValueError("explicit staging reviewer list required")
    reviewers = frozenset(staging_reviewers)
    if len(reviewers) != len(staging_reviewers):
        raise ValueError("duplicate reviewer")
    sources = validate_source_register(bundle["source_register"])
    events = bundle["events"]
    if not isinstance(events, list) or not 1 <= len(events) <= 128 or not _fingerprint(bundle["ledger_head_sha256"]):
        raise ValueError("ledger bounds")
    ledger = Ledger(tuple(canonical(e) for e in events))
    original = ledger.read(bundle["ledger_head_sha256"])
    records = {e["payload"]["record_id"]: e["payload"] for e in original if e["kind"] == "record"}
    reviews = {e["payload"]["record_id"]: e["payload"] for e in original if e["kind"] == "review"}
    for r in records.values():
        source = sources.get(r["source_id"])
        if source is None or r["source_sha256"] != source["excerpt_sha256"] or ts(r["issued_at"]) < ts(source["observed_at"]):
            raise ValueError("typed record/source binding mismatch")
    # A revocation is separate from the original ledger; the caller-pinned bundle binds both.
    revocations = bundle["revocations"]
    if not isinstance(revocations, list) or len(revocations) > 64:
        raise ValueError("revocation bounds")
    seen = set()
    applied = set()
    cut = ts(bundle["claim"]["as_of"])
    for row in revocations:
        if not isinstance(row, dict) or set(row) != REVOCATION_FIELDS:
            raise ValueError("revocation shape")
        rid = row["record_id"]
        if not nonempty(rid) or rid in seen or row["reviewer_id"] not in reviewers:
            raise ValueError("revocation scope")
        seen.add(rid)
        review = reviews.get(rid)
        if review is None or row["review_sha256"] != digest(review) or ts(row["revoked_at"]) < ts(review["reviewed_at"]):
            raise ValueError("revocation binding")
        if ts(row["revoked_at"]) <= cut:
            applied.add(rid)
    # Create an in-memory disposable view. Neither original reviewed records nor prior receipts are overwritten.
    view = Ledger()
    for e in original:
        if e["kind"] == "review" and e["payload"]["record_id"] in applied:
            continue
        view = view.append(e["kind"], e["payload"])
    answer = resolve(bundle["claim"], view, view.head, reviewers)
    if not verify_receipt(answer):
        raise ValueError("resolver receipt mismatch")
    # Do not echo source excerpts, locators, typed values, claim text, or reviewer names.
    evidence = [{k: r[k] for k in ("record_id", "source_id", "source_sha256", "record_sha256", "review_sha256")} for r in answer["evidence"]]
    result = {
        "status": "staged_evaluation_only",
        "scope": "educational_staging_only",
        "promotion_authorized": False,
        "review_semantics": "caller-pinned fixture review assertions; no human approval, signature authentication or source fetching",
        "decision": answer["decision"],
        "reason": answer["reason"],
        "claim_sha256": answer["claim_sha256"],
        "as_of": answer["as_of"],
        "original_bundle_sha256": expected_bundle_sha256,
        "original_ledger_head": ledger.head,
        "evaluation_view_head": view.head,
        "underlying_resolver_receipt_sha256": answer["receipt_sha256"],
        "applied_revocation_count": len(applied),
        "source_count": len(sources),
        "record_count": len(records),
        "evidence": evidence,
        "excluded": answer["excluded"],
    }
    return dict(result, receipt_sha256=digest(result))


def main():
    parser = argparse.ArgumentParser(description="Offline typed educational evidence staging check (no promotion).")
    parser.add_argument("--expected-bundle-sha256", required=True)
    parser.add_argument("--staging-reviewer", required=True, action="append")
    args = parser.parse_args()
    try:
        data = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(data) > MAX_INPUT:
            raise ValueError("bundle too large")
        result = validate_bundle(strict_json(data), args.expected_bundle_sha256, args.staging_reviewer)
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError):
        # Suppress untrusted content and local paths in the terminal or CI receipt.
        print(json.dumps({"status": "blocked", "promotion_authorized": False, "reason": "staging input or trust-boundary validation failed"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
