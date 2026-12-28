"""Operator-pinned, read-only relationship projection.

The existing reviewed numeric cache and reviewed relation graph are distinct.
Only a locally provisioned, reviewed, byte-pinned public-source bundle can
supply graph edges. A hash is integrity, not evidence of semantic entailment;
the operator is responsible for the independent review behind the pin.
No request input, model-generated edge, network fetch, user memory, or
unqualified model artifact can enter this projection.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from .specialists import ReviewedFact, SpecialistError, _validate_evidence, try_specialist_reply, _small_text, _key

MAX_BUNDLE_BYTES = 256 * 1024
MAX_RECORDS = 128
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,80}\Z")
_RECORD_KEYS = frozenset({
    "record_id", "source_id", "subject", "relation", "object", "source_url",
    "source_text", "source_sha256", "evidence_start", "evidence_end",
    "reviewed_by", "reviewed_at", "expires_at", "approved", "scope",
})


def _utc(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("invalid timestamp")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None or stamp.utcoffset().total_seconds() != 0:
        raise ValueError("UTC required")
    return stamp


def _json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))


def _record(row, now):
    alias_keys = {"subject_identity", "subject_aliases", "alias_evidence_sha256"}
    if not isinstance(row, dict) or set(row) not in (_RECORD_KEYS, _RECORD_KEYS | alias_keys):
        raise ValueError("invalid reviewed relation record")
    alias_binding = {}
    if alias_keys <= set(row):
        ident, aliases, digest = row["subject_identity"], row["subject_aliases"], row["alias_evidence_sha256"]
        if (not isinstance(ident, str) or not re.fullmatch(r"Q[1-9][0-9]{0,15}", ident)
                or row["source_url"] != "https://www.wikidata.org/wiki/" + ident
                or not isinstance(digest, str) or not _SHA.fullmatch(digest)
                or not isinstance(aliases, list) or len(aliases)>16
                or not all(_small_text(a) for a in aliases)
                or len({_key(a) for a in aliases}) != len(aliases)):
            raise ValueError("invalid independently reviewed public entity alias binding")
        # Exact bundle pin plus existing admin review binds aliases, not model inference.
        alias_binding = {"subject_identity":ident,"subject_aliases":aliases,"alias_evidence_sha256":digest}
    if row["approved"] is not True or row["scope"] != "public_nonpersonal":
        raise ValueError("review or public scope missing")
    if not isinstance(row["reviewed_by"], str) or not _ID.fullmatch(row["reviewed_by"]):
        raise ValueError("reviewer identity required")
    if not _utc(row["reviewed_at"]) <= now < _utc(row["expires_at"]):
        raise ValueError("review not current")
    url = row["source_url"]
    if not isinstance(url, str) or len(url) > 512 or any(x.isspace() or ord(x) < 32 for x in url):
        raise ValueError("invalid citation")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("source must be a public HTTPS citation, never a fetch target")
    body = row["source_text"]
    digest = row["source_sha256"]
    if not isinstance(body, str) or not body or len(body) > 16384 or not isinstance(digest, str) or not _SHA.fullmatch(digest):
        raise ValueError("invalid source snapshot")
    if not compare_digest(sha256(body.encode("utf-8")).hexdigest(), digest):
        raise ValueError("source snapshot digest mismatch")
    start, end = row["evidence_start"], row["evidence_end"]
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(body) or not body[start:end].strip():
        raise ValueError("invalid evidence span")
    fact = ReviewedFact(row["record_id"], row["source_id"], row["subject"], row["relation"], row["object"], "", True)
    # Reuse the repository's typed graph validation rather than expanding its vocabulary.
    fact = replace(fact, sha256=fact.expected_digest())
    _validate_evidence((fact,))
    provenance = {"record_id": fact.record_id, "source_id": fact.source_id,
                  "source_url": url, "source_sha256": digest,
                  "evidence_start": start, "evidence_end": end,
                  "reviewed_at": row["reviewed_at"], "expires_at": row["expires_at"], **alias_binding}
    return fact, provenance


def _bundle_path(configured):
    """Resolve only fixed server-owned locations; never use input as a path."""
    if configured == "/var/data/qc-reviewed-relations.json":
        return Path("/var/data/qc-reviewed-relations.json")
    if configured == "data/qc-reviewed-relations.json":
        return Path("data/qc-reviewed-relations.json")
    return None


def load_reviewed_relationship_bundle(mode):
    """No bundle or any invalid/expired row => empty projection, never partial graph.
    Call only in the trusted server runtime, not as a user-supplied path API.
    """
    if mode not in ("research", "lab"):
        return (), {}
    filename = os.environ.get("QC_REVIEWED_RELATION_BUNDLE")
    pin = os.environ.get("QC_REVIEWED_RELATION_SHA256")
    if not filename or not isinstance(pin, str) or not _SHA.fullmatch(pin):
        return (), {}
    try:
        path = _bundle_path(filename)
        if path is None or not path.is_file() or path.is_symlink():
            return (), {}
        with path.open("rb") as stream:
            raw = stream.read(MAX_BUNDLE_BYTES + 1)
        if len(raw) > MAX_BUNDLE_BYTES or not compare_digest(sha256(raw).hexdigest(), pin):
            return (), {}
        doc = _json(raw)
        if not isinstance(doc, dict) or set(doc) != {"schema", "mode", "records"} or doc["schema"] != "qc-reviewed-relations-v1" or mode != doc["mode"]:
            return (), {}
        rows = doc["records"]
        if not isinstance(rows, list) or not 0 < len(rows) <= MAX_RECORDS:
            return (), {}
        now = datetime.now(timezone.utc)
        pairs = [_record(row, now) for row in rows]
        facts = _validate_evidence(fact for fact, _ in pairs)
        # Existing runtime checks exact identity, ambiguity, every path link.
        return facts, {fact.record_id: {**source, "bundle_sha256": pin, "fact_sha256": fact.sha256}
                       for fact, source in pairs}
    except (OSError, ValueError, TypeError, KeyError, OverflowError, UnicodeError, SpecialistError):
        return (), {}



def reviewable_relation(mode, record_id, bundle_sha256):
    """Return only server-owned manifest bindings, never user-supplied facts."""
    facts, sources = load_reviewed_relationship_bundle(mode)
    source = sources.get(record_id) if isinstance(record_id, str) else None
    if source is None or source["bundle_sha256"] != bundle_sha256:
        raise ValueError("review must pin an eligible relationship bundle")
    fact = next(f for f in facts if f.record_id == record_id)
    return {"record_id": record_id, "source_id": source["source_id"],
            "source_sha256": source["source_sha256"], "bundle_sha256": bundle_sha256,
            "fact_sha256": fact.sha256}


def load_reviewed_relationships(db_path, mode):
    """Project only independently admin-approved, current, exact source bindings."""
    from core.database import get_db, sha256 as db_sha256
    facts, sources = load_reviewed_relationship_bundle(mode)
    if not facts:
        return (), {}
    try:
        with get_db(db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM approved_context_reviews WHERE mode=? AND status='approved' "
                "AND revoked_at IS NULL AND review_key LIKE 'public_relation:%' LIMIT ?",
                (mode, MAX_RECORDS+1),
            ).fetchall()
        if len(rows) > MAX_RECORDS:
            return (), {}
        current = {f.record_id: f for f in facts}
        approved = {}
        now = datetime.now(timezone.utc)
        for row in rows:
            manifest = row["manifest_json"]
            if not isinstance(manifest, str) or len(manifest)>4096 or not compare_digest(db_sha256(manifest), row["review_digest"]):
                return (), {}
            m = _json(manifest)
            if (not isinstance(m,dict) or set(m)!={"id","mode","kind","content","reviewed_at"}
                    or m["id"] != row["review_id"] or not _SHA.fullmatch(row["review_digest"])
                    or not re.fullmatch(r"[0-9a-f]{32}",m["id"]) or m["mode"] != mode
                    or m["kind"] != "public_relation" or m["reviewed_at"] != row["reviewed_at"]
                    or _utc(m["reviewed_at"])>now):
                return (), {}
            c = m["content"]
            if not isinstance(c,dict) or set(c)!={"record_id","source_id","source_sha256","bundle_sha256","fact_sha256"}:
                return (), {}
            ident = c["record_id"]
            source = sources.get(ident) if isinstance(ident,str) else None
            if source is None or row["review_key"]!="public_relation:"+ident or ident in approved:
                return (), {}
            # The operator bundle itself is also time-limited; the explicit
            # admin review must postdate its independent source review.
            expected = {key: source[key] for key in c}
            if c != expected or _utc(m["reviewed_at"]) < _utc(source["reviewed_at"]):
                return (), {}
            approved[ident] = {**source,"review_id":m["id"],"review_digest":row["review_digest"]}
        return tuple(current[ident] for ident in approved), approved
    except Exception:
        return (), {}

def load_neural_source_snapshot(db_path, mode):
    """Private model input only: reviewed source spans, never a public projection.
    Rebind exact bundle bytes and every approved review before using source text.
    """
    facts, sources = load_reviewed_relationships(db_path, mode)
    if not facts:
        return (), {}, {}
    try:
        pin = os.environ.get("QC_REVIEWED_RELATION_SHA256")
        path = _bundle_path(os.environ.get("QC_REVIEWED_RELATION_BUNDLE"))
        if path is None or path.is_symlink() or not path.is_file():
            return (), {}, {}
        with path.open("rb") as stream:
            raw = stream.read(MAX_BUNDLE_BYTES+1)
        if len(raw)>MAX_BUNDLE_BYTES or not isinstance(pin,str) or not compare_digest(sha256(raw).hexdigest(),pin):
            return (), {}, {}
        doc = _json(raw)
        if doc.get("mode") != mode or doc.get("schema") != "qc-reviewed-relations-v1":
            return (), {}, {}
        active = {f.record_id:f for f in facts}
        spans = {}
        for record in doc["records"]:
            ident=record["record_id"]
            if ident not in active:
                continue
            fact, provenance = _record(record, datetime.now(timezone.utc))
            if fact != active[ident] or sources[ident]["bundle_sha256"] != pin or provenance["source_sha256"] != sources[ident]["source_sha256"]:
                return (), {}, {}
            spans[ident] = record["source_text"][record["evidence_start"]:record["evidence_end"]]
        if set(spans) != set(active):
            return (), {}, {}
        # A revocation during reading invalidates the complete snapshot.
        if load_reviewed_relationships(db_path,mode) != (facts,sources):
            return (), {}, {}
        return facts, sources, spans
    except (OSError, ValueError, KeyError, TypeError, AttributeError, UnicodeError, OverflowError, SpecialistError):
        return (), {}, {}


def add_relation_provenance(reply, sources):
    """Bind each existing graph proof record to its independently reviewed source.
    A proof lacking a source binding cannot be relabeled as verified.
    """
    if not reply or reply.get("proof", {}).get("kind") != "reviewed_relation_path":
        return reply
    for link in reply["proof"]["links"]:
        for record in link["records"]:
            source = sources.get(record["record_id"])
            if source is None or source["source_id"] != record["source_id"]:
                return {"reply": "I cannot verify the reviewed relationship source.",
                        "engine": "local:specialists:held", "proof_verified": False,
                        "reasoning_trace": [], "specialist_status": "held"}
            record["reviewed_source"] = dict(source)
    return reply


def verify_semantic_proposal(question, proposal_json, facts, sources):
    """Private adapter for actual semantic readers: execute the proposed path,
    never turn a semantically unqualified interpretation into a verified answer.
    The proposal cannot add facts, specify a source, or inject instructions.
    """
    if not isinstance(question, str) or not isinstance(proposal_json, str) or len(proposal_json) > 1024:
        return {"status": "held", "answer_verified": False}
    try:
        p = _json(proposal_json)
        if not isinstance(p, dict) or set(p) != {"question_sha256", "subject", "relations"}:
            raise ValueError("invalid proposal")
        if p["question_sha256"] != sha256(question.encode()).hexdigest():
            raise ValueError("question binding mismatch")
        if not isinstance(p["subject"], str) or not isinstance(p["relations"], list) or not 1 <= len(p["relations"]) <= 3 or not all(isinstance(r,str) and re.fullmatch(r"[a-z_]+",r) for r in p["relations"]):
            raise ValueError("invalid typed proposal")
        if "|" in p["subject"] or "\n" in p["subject"] or "\r" in p["subject"]:
            raise ValueError("invalid subject")
        path = "Evidence path: " + " | ".join([p["subject"], *p["relations"]])
        reply = add_relation_provenance(try_specialist_reply(path, evidence=facts), sources)
        if not reply or not reply.get("proof_verified"):
            return {"status": "held", "answer_verified": False}
        return {"status": "conditional_path_verified", "answer_verified": False,
                "semantic_interpretation_qualified": False, "conditional_proof": reply["proof"]}
    except (ValueError, TypeError, KeyError, UnicodeError):
        return {"status": "held", "answer_verified": False}
