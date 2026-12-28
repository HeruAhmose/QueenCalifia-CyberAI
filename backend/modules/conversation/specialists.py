"""Bounded, read-only cognitive specialist registry.

This module is a small executable vertical slice, not a trained general model.
It neither calls the network nor executes tools, writes memory, or grants
privileges. Call only *after* the existing prompt/safety boundary. A request
that does not match the bounded grammar is left to the ordinary conversation
engine. Unavailable specialists are advertised explicitly, never simulated.

Evidence is supplied exclusively by a trusted server-side reviewed projection,
NOT by a request field or by parsing facts out of a user's message.
"""
from __future__ import annotations

import ast
from datetime import datetime, timezone
import math
import hashlib
import json
import re
from dataclasses import dataclass
from fractions import Fraction
from hmac import compare_digest
from typing import Callable, Iterable, Mapping

_MAX_EXPRESSION = 200
_MAX_TOKENS = 64
_MAX_NUMBER_DIGITS = 32
_MAX_BITS = 4096
_MAX_FACTS = 128
_MAX_HOPS = 3
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,80}\Z")
_SHA256 = re.compile(r"[a-f0-9]{64}\Z")
# Deliberately bounded educational relationships; no arbitrary property lookup.
_RELATIONS = frozenset({
    "located_in", "part_of", "kind_of", "authored_by", "published_in",
    "year", "unit", "equivalent_to",
})
_NUMBER = r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)"
_TOKEN = re.compile(rf"{_NUMBER}|[+*/()\-]")
_CALC_PREFIX = re.compile(r"^(?:calculate|compute|evaluate|what is|what's)\s+", re.I)
_EVIDENCE_PREFIX = re.compile(r"^evidence(?: path)?\s*:\s*", re.I)
_NUMERIC_PREFIX = re.compile(r"^evidence value\s*:\s*", re.I)
# The approved_context module restricts shared projections to these exact keys.
_NUMERIC_KEYS = {
    key.casefold(): key for key in (
        "coinbase.BTC-USD.price", "coinbase.ETH-USD.price",
        "fred.GDP.latest_value", "fred.UNRATE.latest_value", "fred.CPIAUCSL.latest_value",
    )
}


class SpecialistError(ValueError):
    """Bounded operation unavailable or could not be verified."""


@dataclass(frozen=True)
class ArithmeticRequest:
    expression: str


@dataclass(frozen=True)
class EvidenceRequest:
    subject: str
    relations: tuple[str, ...]


@dataclass(frozen=True)
class NumericEvidenceRequest:
    key: str


@dataclass(frozen=True)
class ReviewedFact:
    """A normalized, explicitly reviewed *nonpersonal public* edge.

    Approval is a responsibility of the calling server projection. A content
    digest binds the exact tuple; it is integrity evidence, not authentication.
    Never construct these from user JSON or treat a digest as approval.
    """

    record_id: str
    source_id: str
    subject: str
    relation: str
    object: str
    sha256: str
    approved: bool
    revoked: bool = False
    scope: str = "public_nonpersonal"

    def expected_digest(self) -> str:
        return hashlib.sha256(json.dumps(
            [self.record_id, self.source_id, self.subject, self.relation, self.object],
            ensure_ascii=False, separators=(",", ":"),
        ).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Specialist:
    id: str
    capability: str
    implementation: Callable | None

    def public(self) -> dict:
        return {
            "id": self.id,
            "name": self.id,
            "description": self.capability,
            "status": "available" if self.implementation is not None else "unavailable",
            "capability": self.capability,
            "available": self.implementation is not None,
            "scope": "bounded_local" if self.implementation is not None else "unavailable",
        }


def _key(text: str) -> str:
    return " ".join(text.split()).casefold()


def _small_text(text: str) -> bool:
    # Do not make multiline, markup, control characters, or long free-form notes
    # into graph entities. This is intentionally a narrow typed relationship API.
    return (isinstance(text, str) and 0 < len(text) <= 120
            and bool(re.fullmatch(r"[\w .,'()\-:!?&/\"’‘“”]+", text, re.UNICODE))
            and bool(text.strip()))


def _parse_request(message: str):
    if not isinstance(message, str):
        return None
    original = message.strip()
    np = _NUMERIC_PREFIX.match(original)
    if np:
        raw = original[np.end():].strip()
        return NumericEvidenceRequest(_NUMERIC_KEYS.get(raw.casefold(), raw))
    ep = _EVIDENCE_PREFIX.match(original)
    if ep:
        values = tuple(x.strip() for x in original[ep.end():].split("|"))
        return EvidenceRequest(values[0], tuple(_key(x).replace(" ", "_") for x in values[1:]))
    prefix = _CALC_PREFIX.match(original)
    candidate = original[prefix.end():] if prefix else original
    # Strip sentence punctuation only (not a trailing decimal point).
    candidate = candidate.rstrip("?").strip()
    if candidate.endswith(".") and not candidate.endswith(".."):
        candidate = candidate[:-1].rstrip()
    replacements = (
        ("multiplied by", "*"), ("divided by", "/"), ("times", "*"),
        ("plus", "+"), ("minus", "-"),
    )
    for phrase, op in replacements:
        candidate = re.sub(rf"\b{phrase}\b", op, candidate, flags=re.I)
    candidate = candidate.translate(str.maketrans({"×": "*", "÷": "/", "−": "-"}))
    # Ordinary dialogue is left alone; only numeric operator expressions match.
    if not re.fullmatch(r"[0-9.+*/()\-\s]+", candidate):
        return None
    if not prefix and not re.search(r"[+*/()\-]", candidate):
        return None
    return ArithmeticRequest(candidate.strip())


def _scope_check(request: ArithmeticRequest | EvidenceRequest | NumericEvidenceRequest) -> None:
    if isinstance(request, ArithmeticRequest):
        expression = request.expression
        if len(expression) > _MAX_EXPRESSION:
            raise SpecialistError("arithmetic request exceeds the bounded expression limit")
        tokens = _TOKEN.findall(expression)
        if not tokens or len(tokens) > _MAX_TOKENS:
            raise SpecialistError("arithmetic request exceeds the bounded token limit")
        if "".join(tokens) != re.sub(r"\s", "", expression):
            raise SpecialistError("only ordinary arithmetic operators are supported")
        if any(len(t.replace(".", "")) > _MAX_NUMBER_DIGITS for t in tokens):
            raise SpecialistError("a number exceeds the bounded digit limit")
    elif isinstance(request, EvidenceRequest):
        if (not _small_text(request.subject) or not 1 <= len(request.relations) <= _MAX_HOPS
                or not all(r in _RELATIONS for r in request.relations)):
            raise SpecialistError("unsupported evidence query; use a subject and one to three supported relations")
    elif isinstance(request, NumericEvidenceRequest):
        if request.key not in _NUMERIC_KEYS.values():
            raise SpecialistError("unsupported approved numeric evidence key")
    else:
        raise SpecialistError("unsupported request")


def _bounded(value: Fraction) -> Fraction:
    if value.numerator.bit_length() > _MAX_BITS or value.denominator.bit_length() > _MAX_BITS:
        raise SpecialistError("arithmetic result exceeds the bounded precision limit")
    return value


def _calculate_ast(expression: str) -> Fraction:
    """Primary exact rational evaluator: AST is parsed, never evaluated as code."""
    try:
        tree = ast.parse(expression, mode="eval")
    except (SyntaxError, ValueError, RecursionError):
        raise SpecialistError("invalid arithmetic expression") from None
    if sum(1 for _ in ast.walk(tree)) > 2 * _MAX_TOKENS:
        raise SpecialistError("arithmetic expression is too complex")

    def walk(node) -> Fraction:
        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            raw = ast.get_source_segment(expression, node)
            if raw is None or not re.fullmatch(_NUMBER, raw):
                raise SpecialistError("unsupported number")
            return _bounded(Fraction(raw))
        if isinstance(node, ast.UnaryOp) and type(node.op) in (ast.UAdd, ast.USub):
            value = walk(node.operand)
            return _bounded(-value if isinstance(node.op, ast.USub) else value)
        if isinstance(node, ast.BinOp) and type(node.op) in (ast.Add, ast.Sub, ast.Mult, ast.Div):
            left, right = walk(node.left), walk(node.right)
            if isinstance(node.op, ast.Add):
                return _bounded(left + right)
            if isinstance(node.op, ast.Sub):
                return _bounded(left - right)
            if isinstance(node.op, ast.Mult):
                return _bounded(left * right)
            if not right:
                raise SpecialistError("division by zero is undefined")
            return _bounded(left / right)
        raise SpecialistError("unsupported arithmetic operator")

    return walk(tree.body)


def _calculate_independent(expression: str) -> Fraction:
    """Independent token grammar, used to verify the primary AST result."""
    tokens = _TOKEN.findall(expression)
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def pop():
        nonlocal position
        value = peek()
        if value is None:
            raise SpecialistError("unexpected end of arithmetic expression")
        position += 1
        return value

    def factor():
        value = pop()
        if value in ("+", "-"):
            n = factor()
            return _bounded(-n if value == "-" else n)
        if value == "(":
            n = expr()
            if pop() != ")":
                raise SpecialistError("unmatched parenthesis")
            return n
        if re.fullmatch(_NUMBER, value):
            return _bounded(Fraction(value))
        raise SpecialistError("invalid arithmetic operand")

    def term():
        out = factor()
        while peek() in ("*", "/"):
            operator = pop()
            right = factor()
            if operator == "/" and not right:
                raise SpecialistError("division by zero is undefined")
            out = _bounded(out * right if operator == "*" else out / right)
        return out

    def expr():
        out = term()
        while peek() in ("+", "-"):
            operator = pop()
            right = term()
            out = _bounded(out + right if operator == "+" else out - right)
        return out

    result = expr()
    if position != len(tokens):
        raise SpecialistError("unexpected arithmetic token")
    return result


def _validate_evidence(facts: Iterable[ReviewedFact]) -> tuple[ReviewedFact, ...]:
    approved = []
    ids = set()
    for n, fact in enumerate(facts):
        if n >= _MAX_FACTS:
            raise SpecialistError("reviewed evidence input exceeds the bounded record limit")
        if not isinstance(fact, ReviewedFact):
            raise SpecialistError("untyped evidence input")
        if fact.approved is not True or fact.revoked is not False or fact.scope != "public_nonpersonal":
            continue
        if (not isinstance(fact.record_id, str) or not _ID.fullmatch(fact.record_id)
                or not isinstance(fact.source_id, str) or not _ID.fullmatch(fact.source_id)
                or not _small_text(fact.subject) or not _small_text(fact.object)
                or not isinstance(fact.relation, str) or fact.relation not in _RELATIONS
                or not isinstance(fact.sha256, str) or not _SHA256.fullmatch(fact.sha256)
                or not compare_digest(fact.sha256, fact.expected_digest())):
            raise SpecialistError("approved evidence failed scope or digest validation")
        if fact.record_id in ids:
            raise SpecialistError("duplicate reviewed record identifier")
        ids.add(fact.record_id)
        approved.append(fact)
    return tuple(approved)


def _ground_subject(subject: str, facts: tuple[ReviewedFact, ...]) -> str:
    # Exact normalized identity only; no fuzzy or implicit aliases.
    key = _key(subject)
    if not any(_key(f.subject) == key for f in facts):
        raise SpecialistError("no reviewed evidence for that exact subject")
    return key


def _retrieve(subject_key: str, relation: str, facts: tuple[ReviewedFact, ...]):
    return tuple(f for f in facts if _key(f.subject) == subject_key and f.relation == relation)


def _review_conflict(matches: tuple[ReviewedFact, ...]) -> tuple[str, tuple[ReviewedFact, ...]]:
    if not matches:
        raise SpecialistError("required relationship is missing from approved evidence")
    objects = {_key(f.object) for f in matches}
    if len(objects) != 1:
        raise SpecialistError("reviewed evidence conflicts; no unique answer is established")
    ordered = tuple(sorted(matches, key=lambda f: f.record_id))
    return ordered[0].object, ordered


def _deduce_path(request: EvidenceRequest, facts: tuple[ReviewedFact, ...]):
    subject = request.subject
    edges = []
    for relation in request.relations:
        key = _ground_subject(subject, facts)
        result, matches = _review_conflict(_retrieve(key, relation, facts))
        edges.append((subject, relation, result, matches))
        subject = result
    return subject, tuple(edges)


def _verify_path(request: EvidenceRequest, result: str, edges, facts) -> bool:
    # Verify every required relation, exact normalized continuity, provenance,
    # and absence of alternate contradictory objects independently.
    if len(edges) != len(request.relations):
        return False
    previous = request.subject
    for required, (subject, relation, obj, matches) in zip(request.relations, edges):
        if (_key(previous) != _key(subject) or relation != required or not matches
                or any(record not in facts or _key(record.subject) != _key(subject)
                       or record.relation != relation or _key(record.object) != _key(obj)
                       for record in matches)):
            return False
        if {_key(record.object) for record in facts
                if _key(record.subject) == _key(subject) and record.relation == relation} != {_key(obj)}:
            return False
        previous = obj
    return _key(previous) == _key(result)


def _timestamp(value: str) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise SpecialistError("invalid reviewed evidence timestamp")
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise SpecialistError("invalid reviewed evidence timestamp") from None
    if stamp.tzinfo is None or stamp.utcoffset() is None or stamp.utcoffset().total_seconds() != 0:
        raise SpecialistError("reviewed evidence timestamp must be UTC")
    return stamp


def _numeric_projection(request: NumericEvidenceRequest, approved_facts: Iterable[Mapping]):
    """Recheck bounded shape/freshness of the server's reviewed projection.

    The approved_context loader is the authorization and digest verification
    authority. This consumer does NOT accept raw data from request payloads, nor
    does it reclassify source data or interpret source/public metadata as commands.
    """
    records = []
    ids = set()
    now = datetime.now(timezone.utc)
    for n, record in enumerate(approved_facts):
        if n >= _MAX_FACTS:
            raise SpecialistError("approved numeric evidence exceeds the bounded record limit")
        if not isinstance(record, Mapping):
            raise SpecialistError("malformed approved numeric projection")
        if record.get("key") != request.key:
            continue
        ident = record.get("id")
        source = record.get("source_id")
        value = record.get("value")
        source_digest = record.get("source_digest")
        review_digest = record.get("review_digest")
        if (not isinstance(ident, str) or not re.fullmatch(r"[0-9a-f]{32}", ident)
                or ident in ids
                or not isinstance(source, str) or not _ID.fullmatch(source)
                or source != ("fred_api" if request.key.startswith("fred.") else "coinbase")
                or type(value) not in (int, float)
                or (type(value) is float and not math.isfinite(value))
                or (type(value) is int and value.bit_length() > 128)
                or not isinstance(source_digest, str) or not _SHA256.fullmatch(source_digest)
                or not isinstance(review_digest, str) or not _SHA256.fullmatch(review_digest)):
            raise SpecialistError("malformed approved numeric evidence")
        fetched = _timestamp(record.get("fetched_at"))
        expires = _timestamp(record.get("expires_at"))
        if not fetched <= now < expires or expires <= fetched:
            raise SpecialistError("approved numeric evidence expired or timestamp invalid")
        ids.add(ident)
        records.append({"id": ident, "key": request.key, "value": value, "source_id": source,
                        "source_digest": source_digest, "review_digest": review_digest,
                        "fetched_at": record["fetched_at"], "expires_at": record["expires_at"]})
    if not records:
        raise SpecialistError("no eligible approved numeric evidence is available")
    # Different current records can disagree; avoid choosing a stale/unsupported value.
    if len({Fraction(str(r["value"])) for r in records}) != 1:
        raise SpecialistError("approved numeric evidence conflicts; no unique value established")
    return tuple(sorted(records, key=lambda r: r["id"]))


def _render(value: Fraction | str, *, expression: str | None = None, edges=()) -> str:
    if isinstance(value, Fraction):
        return f"{expression} = {value} (exact)."
    sources = sorted({record.source_id for _, _, _, records in edges for record in records})
    return f"Reviewed evidence supports: {value}. Sources: {', '.join(sources)}."


# Ten bounded callable roles; two intended capabilities are explicitly absent.
# Routing only advertises availability of the actual function, never a conceptual
# visual node or simulated model.
SPECIALISTS = (
    Specialist("input_router", "strict arithmetic, reviewed numeric lookup and structured evidence grammar", _parse_request),
    Specialist("scope_guard", "bounded read-only operation scope", _scope_check),
    Specialist("arithmetic", "exact rational calculations", _calculate_ast),
    Specialist("provenance", "reviewed public record integrity and scope", _validate_evidence),
    Specialist("entity_grounding", "exact normalized subject identity", _ground_subject),
    Specialist("evidence_retrieval", "reviewed relationship lookup", _retrieve),
    Specialist("conflict_review", "ambiguity and contradiction refusal", _review_conflict),
    Specialist("relation_deduction", "one to three explicit evidence links", _deduce_path),
    Specialist("answer_synthesis", "bounded result and source rendering", _render),
    Specialist("independent_verification", "independent arithmetic and relation proof verification", _calculate_independent),
    Specialist("open_domain_reasoning", "qualified general-language reasoning model", None),
    Specialist("learning_promotion", "qualified training, evaluation and model promotion", None),
)


def specialist_catalog() -> list[dict]:
    return [specialist.public() for specialist in SPECIALISTS]


def try_specialist_reply(message: str, *, evidence: Iterable[ReviewedFact] = (),
                         approved_facts: Iterable[Mapping] = ()) -> dict | None:
    """Return a bounded verified response, a typed refusal, or None to route
    normally. Must run after prompt injection/safety handling. No state writes;
    the conversation handler retains its normal persistence/authentication.
    """
    request = _parse_request(message)
    if request is None:
        return None
    trace = [{"specialist": "input_router", "status": "matched"}]
    try:
        _scope_check(request)
        trace.append({"specialist": "scope_guard", "status": "passed"})
        if isinstance(request, ArithmeticRequest):
            value = _calculate_ast(request.expression)
            trace.append({"specialist": "arithmetic", "status": "computed"})
            if value != _calculate_independent(request.expression):
                raise SpecialistError("independent arithmetic verification disagreed")
            trace.append({"specialist": "independent_verification", "status": "passed"})
            reply = _render(value, expression=request.expression)
            proof = {"kind": "exact_rational", "numerator": str(value.numerator),
                     "denominator": str(value.denominator)}
            engine = "local:specialists:arithmetic"
        elif isinstance(request, NumericEvidenceRequest):
            records = _numeric_projection(request, approved_facts)
            trace.append({"specialist": "provenance", "status": "approved_projection_checked"})
            trace.append({"specialist": "entity_grounding", "status": "exact_key_matched"})
            trace.append({"specialist": "evidence_retrieval", "status": "passed"})
            trace.append({"specialist": "conflict_review", "status": "passed"})
            value = records[0]["value"]
            # Recheck the source projection and bounded value, without inventing a
            # new independent external source. This is provenance, not forecasting.
            if records != _numeric_projection(request, records):
                raise SpecialistError("approved numeric projection verification disagreed")
            trace.append({"specialist": "independent_verification", "status": "projection_rechecked"})
            timestamps = ", ".join(sorted({r["fetched_at"] for r in records}))
            sources = ", ".join(sorted({r["source_id"] for r in records}))
            reply = (f"Approved recorded value for {request.key}: {value}. "
                     f"Source: {sources}; fetched at {timestamps}. "
                     "This is a reviewed observation, not a live quote or forecast.")
            proof = {"kind": "approved_numeric_projection", "value": value, "records": list(records)}
            engine = "local:specialists:approved_numeric"
        else:
            facts = _validate_evidence(evidence)
            trace.append({"specialist": "provenance", "status": "passed",
                          "eligible_records": len(facts)})
            value, edges = _deduce_path(request, facts)
            for role in ("entity_grounding", "evidence_retrieval", "conflict_review", "relation_deduction"):
                trace.append({"specialist": role, "status": "passed"})
            if not _verify_path(request, value, edges, facts):
                raise SpecialistError("independent evidence verification disagreed")
            trace.append({"specialist": "independent_verification", "status": "passed"})
            reply = _render(value, edges=edges)
            proof = {"kind": "reviewed_relation_path", "links": [
                {"subject": subject, "relation": relation, "object": obj,
                 "records": [{"record_id": f.record_id, "source_id": f.source_id,
                              "sha256": f.sha256} for f in records]}
                for subject, relation, obj, records in edges]}
            engine = "local:specialists:evidence"
        trace.append({"specialist": "answer_synthesis", "status": "rendered"})
        return {"reply": reply, "engine": engine, "reasoning_trace": trace,
                "proof_verified": True, "proof": proof, "specialist_status": "verified"}
    except (SpecialistError, ZeroDivisionError, RecursionError, OverflowError) as exc:
        trace.append({"specialist": "bounded_pipeline", "status": "held"})
        return {"reply": f"I cannot verify that within my bounded local specialist: {exc}.",
                "engine": "local:specialists:held", "proof_verified": False,
                "reasoning_trace": trace, "specialist_status": "held"}
