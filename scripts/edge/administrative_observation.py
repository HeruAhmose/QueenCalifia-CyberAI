"""Bounded administrative candidate intake; not proof of permissions or custody."""
from datetime import datetime, timedelta
import re
import independent_evidence_contract as E

ADMIN_GATES = ("delivery-account", "producer-authority", "filesystem-administration", "recovery-media")


def intake(raw, originals, *, expected_scope, expected_commit, now):
    E.require(type(now) is datetime and now.utcoffset() == timedelta(0), "UTC review time required")
    E.identifier(expected_scope)
    E.require(type(expected_commit) is str and re.fullmatch(r"[0-9a-f]{40}", expected_commit),
              "exact commit required")
    E.require(type(originals) is dict and len(originals) <= 64
              and all(type(v) is bytes and 0 < len(v) <= E.MAX_ORIGINAL for v in originals.values())
              and sum(map(len, originals.values())) <= 64*1024*1024, "invalid original inventory")
    p = E.strict_json(raw)
    E.exact(p, "schema scope commit observed_utc administrator origin gates")
    E.require(p["schema"] == "qc-administrative-observations-v1"
              and p["scope"] == expected_scope and p["commit"] == expected_commit
              and p["origin"] == "administrator-reported", "administrative context mismatch")
    E.identifier(p["administrator"])
    observed = E.timestamp(p["observed_utc"])
    E.require(now-E.MAX_AGE <= observed <= now, "administrative observation stale or future")
    gates = p["gates"]
    E.require(type(gates) is dict and set(gates) == set(ADMIN_GATES), "incomplete administrative gates")
    result = {}
    for gate, checks in gates.items():
        E.require(type(checks) is dict and set(checks) == set(E.GATES[gate]), "incomplete administrative checks")
        states = []
        for check in checks.values():
            E.exact(check, "status assertion original_sha256")
            if check["status"] == "unknown":
                E.require(check["assertion"] is None and check["original_sha256"] is None,
                          "unknown observation cannot assert evidence")
                states.append("unknown")
            else:
                E.require(check["status"] == "observed" and type(check["assertion"]) is bool,
                          "explicit boolean assertion required")
                pin = E.hex_digest(check["original_sha256"])
                original = originals.get(pin)
                E.require(type(original) is bytes and E.digest(original) == pin,
                          "administrative original missing or mismatched")
                states.append("asserted" if check["assertion"] else "negative")
        result[gate] = "candidate-reviewable" if all(x == "asserted" for x in states) else "review-required"
    return {"schema": "qc-administrative-intake-v1", "scope": expected_scope,
            "commit": expected_commit, "candidate_sha256": E.digest(raw), "gates": result,
            "independently_verified": False, "production_authorized": False, "merge_authorized": False}
