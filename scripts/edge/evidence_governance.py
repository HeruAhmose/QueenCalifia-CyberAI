"""R14.4 review-only governance wrapper. Trust pins come from outside Git.

No registry, root key, authorization, revocation feed or custody is provisioned.
The caller supplies the independently current state pin and trusted UTC time.
"""
from datetime import datetime, timedelta
import re
import independent_evidence_contract as E

MAX_STATE_AGE = timedelta(hours=24)


def review(packet_raw, registry_raw, originals, governance_raw, *,
           root_public_key, root_sha256, current_governance_sha256,
           expected_sequence, expected_scope, expected_commit,
           historical_manifest_raw, historical_sha256, operator_signatures_raw,
           now, synthetic=False):
    E.require(type(now) is datetime and now.utcoffset() == timedelta(0)
              and type(synthetic) is bool, "explicit UTC and mode required")
    E.require(type(root_public_key) is bytes and len(root_public_key) == 44
              and root_public_key.startswith(E.ED25519_SPKI)
              and E.digest(root_public_key) == E.hex_digest(root_sha256),
              "governance root pin mismatch")
    env = E.strict_json(governance_raw)
    E.require(E.digest(governance_raw) == E.hex_digest(current_governance_sha256),
              "current governance state pin mismatch")
    E.exact(env, "payload signature")
    p = env["payload"]
    E.exact(p, "schema sequence scope commit synthetic registry_sha256 historical_sha256 issued_utc expires_utc status revoked_keys")
    E.require(p["schema"] == "qc-evidence-governance-v1" and p["synthetic"] is synthetic
              and p["scope"] == E.identifier(expected_scope)
              and type(expected_commit) is str and re.fullmatch(r"[0-9a-f]{40}", expected_commit)
              and p["commit"] == expected_commit, "governance context mismatch")
    E.require(type(expected_sequence) is int and 1 <= expected_sequence <= 2**63-1
              and type(p["sequence"]) is int and p["sequence"] == expected_sequence,
              "governance sequence mismatch")
    issued, expires = E.timestamp(p["issued_utc"]), E.timestamp(p["expires_utc"])
    E.require(issued <= now < expires and timedelta(0) < expires-issued <= MAX_STATE_AGE,
              "governance state expired or not yet valid")
    E.require(p["status"] == "active", "assessment not active")
    E.verify_signature(root_public_key, p, E.decode_b64(env["signature"], 64))
    actors = E.registry(registry_raw, p["registry_sha256"], expected_scope, synthetic)
    revoked = p["revoked_keys"]
    E.require(type(revoked) is list and len(revoked) <= 256, "invalid revocation inventory")
    revoked_set = {E.hex_digest(x) for x in revoked}
    E.require(len(revoked_set) == len(revoked), "duplicate revocation")
    E.require(all(key != root_public_key and E.digest(key) not in revoked_set
                  for _, key, _ in actors.values()), "revoked or governance-shared actor key")
    # Every receipt must originate during the issued assessment. A reviewer
    # cannot re-date old operator observations to satisfy a fresh assessment.
    packet = E.strict_json(packet_raw)
    E.exact(packet, "schema receipts")
    E.require(type(packet["receipts"]) is list and len(packet["receipts"]) <= len(E.GATES),
              "invalid receipt inventory")
    counters = E.strict_json(operator_signatures_raw)
    E.exact(counters, "schema signatures")
    E.require(counters["schema"] == "qc-operator-countersignatures-v1"
              and type(counters["signatures"]) is dict
              and len(counters["signatures"]) <= len(E.GATES),
              "invalid operator countersignature inventory")
    seen = set()
    for receipt in packet["receipts"]:
        E.exact(receipt, "payload signature")
        payload = receipt["payload"]
        E.require(type(payload) is dict and "observed_utc" in payload
                  and issued <= E.timestamp(payload["observed_utc"]),
                  "observation predates assessment")
        gate = E.identifier(payload.get("gate"))
        operator = E.identifier(payload.get("operator"))
        E.require(gate in E.GATES and gate not in seen and operator in actors,
                  "invalid countersignature scope")
        role, key, gates = actors[operator]
        E.require(role == "operator" and gate in gates
                  and gate in counters["signatures"], "operator countersignature required")
        binding = {"schema": "qc-operator-countersignature-v1",
                   "receipt_sha256": E.digest(E.canonical(receipt)),
                   "governance_state_sha256": current_governance_sha256}
        E.verify_signature(key, binding, E.decode_b64(counters["signatures"][gate], 64))
        seen.add(gate)
    E.require(set(counters["signatures"]) == seen, "unexpected operator countersignature")
    history = historical_index(historical_manifest_raw, historical_sha256, p["historical_sha256"])
    result = E.evaluate(packet_raw, registry_raw, p["registry_sha256"], originals,
                        expected_commit=expected_commit, expected_scope=expected_scope,
                        now=now, synthetic=synthetic)
    # Do not upgrade any historical claim, even if a new receipt shares its hash.
    result["governance_state_sha256"] = current_governance_sha256
    result["governance_sequence"] = expected_sequence
    result["historical_manifest_sha256"] = historical_sha256
    result["historical_records"] = len(history)
    result["historical_claims_promoted"] = False
    result["packet_sha256"] = E.digest(packet_raw)
    result["operator_signatures_sha256"] = E.digest(operator_signatures_raw)
    result["external_currentness_and_independence_attested"] = False
    return result


def historical_index(raw, expected_sha, issued_sha):
    obj = E.strict_json(raw)
    E.require(E.digest(raw) == E.hex_digest(expected_sha) == E.hex_digest(issued_sha),
              "historical index pin mismatch")
    E.exact(obj, "schema records")
    E.require(obj["schema"] == "qc-historical-evidence-index-v1"
              and type(obj["records"]) is list and len(obj["records"]) <= 256,
              "invalid historical index")
    ids = set()
    for record in obj["records"]:
        E.exact(record, "id sha256 origin")
        ident = E.identifier(record["id"])
        E.require(ident not in ids and record["origin"] in
                  ("operator-reported", "repository-tested", "unverified"),
                  "invalid historical origin or duplicate record")
        E.hex_digest(record["sha256"])
        ids.add(ident)
    return obj["records"]


def advance_checkpoint(raw, *, previous, previous_sha256, old_root, new_root,
                       expected_new_root_sha256, now):
    """Pure transition verifier. External durable custody supplies current pins."""
    E.require(type(now) is datetime and now.utcoffset() == timedelta(0), "UTC required")
    E.exact(previous, "sequence state_sha256 root_sha256")
    E.require(E.digest(E.canonical(previous)) == E.hex_digest(previous_sha256),
              "previous checkpoint pin mismatch")
    E.require(type(previous["sequence"]) is int and 1 <= previous["sequence"] < 2**63-1,
              "invalid previous sequence")
    E.hex_digest(previous["state_sha256"])
    for key in (old_root, new_root):
        E.require(type(key) is bytes and len(key) == 44 and key.startswith(E.ED25519_SPKI),
                  "invalid root key")
    E.require(E.digest(old_root) == E.hex_digest(previous["root_sha256"])
              and E.digest(new_root) == E.hex_digest(expected_new_root_sha256),
              "root continuity or new root pin mismatch")
    env = E.strict_json(raw)
    E.exact(env, "payload old_signature new_signature")
    p = env["payload"]
    E.exact(p, "schema previous_checkpoint_sha256 sequence state_sha256 old_root_sha256 new_root_sha256 issued_utc expires_utc")
    E.require(p["schema"] == "qc-governance-checkpoint-transition-v1"
              and p["previous_checkpoint_sha256"] == previous_sha256
              and type(p["sequence"]) is int and p["sequence"] == previous["sequence"] + 1,
              "checkpoint rollback, replay or skipped sequence")
    E.require(p["old_root_sha256"] == E.digest(old_root)
              and p["new_root_sha256"] == E.digest(new_root), "transition root mismatch")
    E.require(E.hex_digest(p["state_sha256"]) != previous["state_sha256"], "state must advance")
    issued, expires = E.timestamp(p["issued_utc"]), E.timestamp(p["expires_utc"])
    E.require(issued <= now < expires and timedelta(0) < expires-issued <= MAX_STATE_AGE,
              "transition expired or future")
    E.verify_signature(old_root, p, E.decode_b64(env["old_signature"], 64))
    E.verify_signature(new_root, p, E.decode_b64(env["new_signature"], 64))
    return {"sequence": p["sequence"], "state_sha256": p["state_sha256"],
            "root_sha256": p["new_root_sha256"]}
