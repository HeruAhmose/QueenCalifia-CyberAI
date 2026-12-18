"""R14.3 review-only signed evidence acceptance. No host or cloud actions.

An independent, externally pinned reviewer registry is a trust input, not
created by this module. Signatures bind assertions, not physical truth.
No function returns production authorization.
"""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

DOMAIN = b"QC-INDEPENDENT-EVIDENCE-v1\x00"
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
MAX_JSON = 128 * 1024
MAX_ORIGINAL = 16 * 1024 * 1024
MAX_AGE = timedelta(hours=24)
HEX = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
GATES = {
    "recovery-media": ("media_identity", "filesystem_permissions", "mount_policy",
                       "encrypted_identity_digest", "independent_custody"),
    "delivery-account": ("effective_identity", "supplementary_groups", "sudo_denial",
                         "docker_denial", "recovery_key_denial", "database_credential_denial",
                         "effective_service_policy"),
    "producer-authority": ("authorized_callers", "executable_provenance",
                           "invocation_permissions", "privilege_boundary"),
    "filesystem-administration": ("ancestor_ownership", "effective_acls",
                                  "mount_namespace", "privileged_access_review"),
    "host-memory": ("protected_host_storage", "paging_policy", "hibernation_policy",
                    "crash_dump_policy", "checkpoint_policy", "saved_state_policy",
                    "guest_swap_policy", "guest_core_policy"),
    "immutable-retention": ("independent_retention_authority", "effective_retention_policy",
                            "retention_enforcement_evidence"),
    "codeql": ("exact_commit", "complete_alert_inventory", "original_dataflow_traces",
               "independent_disposition"),
}


class EvidenceError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise EvidenceError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def strict_json(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_JSON, "invalid JSON size")
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, "duplicate JSON key")
            out[k] = v
        return out
    def invalid_constant(_):
        raise EvidenceError("nonfinite JSON value")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=invalid_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise EvidenceError("invalid evidence JSON") from None


def exact(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys.split()), "unexpected evidence fields")


def identifier(value):
    require(type(value) is str and ID.fullmatch(value), "invalid identifier")
    return value


def hex_digest(value):
    require(type(value) is str and HEX.fullmatch(value), "invalid digest")
    return value


def timestamp(value):
    require(type(value) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value),
            "UTC timestamp required")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise EvidenceError("invalid UTC timestamp") from None


def decode_b64(value, size):
    require(type(value) is str and len(value) <= 256, "invalid encoded value")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise EvidenceError("invalid encoded value") from None
    require(len(raw) == size and base64.b64encode(raw).decode("ascii") == value,
            "invalid encoded value size or form")
    return raw


def registry(raw, expected_sha, scope, synthetic):
    """The expected digest must come from independent governance, not the report."""
    obj = strict_json(raw)
    require(digest(raw) == hex_digest(expected_sha), "registry digest mismatch")
    exact(obj, "schema scope synthetic actors")
    require(obj["schema"] == "qc-independent-reviewer-registry-v1"
            and obj["scope"] == scope and obj["synthetic"] is synthetic,
            "registry scope mismatch")
    actors = obj["actors"]
    require(type(actors) is list and 2 <= len(actors) <= 32, "invalid actor registry")
    by_id, keys = {}, set()
    for a in actors:
        exact(a, "actor role public_key gates")
        name = identifier(a["actor"])
        require(name not in by_id and a["role"] in ("operator", "reviewer"), "invalid actor role")
        key = decode_b64(a["public_key"], 44)
        require(key.startswith(ED25519_SPKI) and key not in keys, "invalid or reused reviewer key")
        gates = a["gates"]
        require(type(gates) is list and all(type(g) is str and g in GATES for g in gates)
                and len(set(gates)) == len(gates), "invalid actor gate scope")
        keys.add(key)
        by_id[name] = (a["role"], key, frozenset(gates))
    return by_id


def verify_signature(key, payload, signature):
    # Fixed executable and fixed argument structure; only public material and
    # sanitized assertions are written to private, ephemeral scratch.
    with tempfile.TemporaryDirectory(prefix="qc-evidence-review-") as tmp:
        root = Path(tmp)
        (root / "public.der").write_bytes(key)
        (root / "message").write_bytes(DOMAIN + canonical(payload))
        (root / "signature").write_bytes(signature)
        try:
            result = subprocess.run(
                ["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                 "-inkey", str(root / "public.der"), "-rawin", "-in", str(root / "message"),
                 "-sigfile", str(root / "signature")],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            raise EvidenceError("signature verifier unavailable") from None
    require(result.returncode == 0, "reviewer signature invalid")


def evaluate(packet_raw, registry_raw, registry_sha256, originals, *,
             expected_commit, expected_scope, now, synthetic=False):
    """Validate a bounded set of signed receipts against independently pinned context.

    originals maps SHA-256 to private original bytes supplied by the caller.
    A successful receipt is a verified reviewer assertion, not an observation
    made by this program. The caller must establish trust in registry custody,
    reviewer independence, the acquisition procedure, and clock externally.
    Synthetic receipts can never satisfy a real review.
    """
    require(type(synthetic) is bool and type(now) is datetime and now.utcoffset() == timedelta(0),
            "explicit UTC review time and mode required")
    require(type(expected_commit) is str and re.fullmatch(r"[0-9a-f]{40}", expected_commit),
            "exact commit required")
    identifier(expected_scope)
    require(type(originals) is dict and len(originals) <= 64, "invalid original evidence inventory")
    require(all(type(v) is bytes and 0 < len(v) <= MAX_ORIGINAL for v in originals.values())
            and sum(map(len, originals.values())) <= 64 * 1024 * 1024,
            "original evidence inventory exceeds bounds")
    actors = registry(registry_raw, registry_sha256, expected_scope, synthetic)
    packet = strict_json(packet_raw)
    exact(packet, "schema receipts")
    require(packet["schema"] == "qc-independent-evidence-v1", "invalid packet schema")
    receipts = packet["receipts"]
    require(type(receipts) is list and len(receipts) <= len(GATES), "invalid receipt inventory")
    statuses = {g: "unverified" for g in GATES}
    seen = set()
    for envelope in receipts:
        exact(envelope, "payload signature")
        p = envelope["payload"]
        exact(p, "schema gate scope commit registry_sha256 synthetic operator reviewer observed_utc reviewed_utc method limitations checks")
        require(p["schema"] == "qc-independent-observation-v1"
                and p["scope"] == expected_scope and p["commit"] == expected_commit
                and p["registry_sha256"] == registry_sha256
                and p["synthetic"] is synthetic, "receipt context mismatch")
        gate = identifier(p["gate"])
        require(gate in GATES and gate not in seen, "unknown or duplicate gate")
        seen.add(gate)
        operator, reviewer = identifier(p["operator"]), identifier(p["reviewer"])
        require(operator != reviewer and operator in actors and reviewer in actors,
                "independent registered actors required")
        op, rev = actors[operator], actors[reviewer]
        require(op[0] == "operator" and rev[0] == "reviewer"
                and gate in op[2] and gate in rev[2], "actor scope mismatch")
        observed, reviewed = timestamp(p["observed_utc"]), timestamp(p["reviewed_utc"])
        require(now - MAX_AGE <= observed <= reviewed <= now, "stale or future observation")
        require(p["method"] in ("direct-observation", "private-original-review"), "invalid acquisition method")
        require(type(p["limitations"]) is list and len(p["limitations"]) <= 16
                and all(type(x) is str and 0 < len(x) <= 256 for x in p["limitations"]),
                "invalid limitations")
        checks = p["checks"]
        require(type(checks) is dict and set(checks) == set(GATES[gate]), "incomplete gate checks")
        verify_signature(rev[1], p, decode_b64(envelope["signature"], 64))
        passed = True
        for check in checks.values():
            exact(check, "result original_sha256")
            require(check["result"] in ("pass", "fail", "unknown"), "invalid check result")
            pin = hex_digest(check["original_sha256"])
            raw = originals.get(pin)
            require(type(raw) is bytes and 0 < len(raw) <= MAX_ORIGINAL
                    and digest(raw) == pin, "original evidence missing or mismatched")
            passed = passed and check["result"] == "pass"
        # A limitation is never silently discarded to claim acceptance.
        statuses[gate] = ("synthetic-pass" if synthetic else "reviewer-attested-pass") \
            if passed and not p["limitations"] else "review-required"
    return {
        "schema": "qc-independent-evidence-evaluation-v1",
        "commit": expected_commit, "scope": expected_scope, "synthetic": synthetic,
        "gates": statuses,
        "all_reviewer_attestations_pass": not synthetic and
            all(v == "reviewer-attested-pass" for v in statuses.values()),
        "physical_observations_performed": False,
        "production_authorized": False,
        "merge_authorized": False,
    }
