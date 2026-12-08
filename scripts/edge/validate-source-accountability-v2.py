#!/usr/bin/env python3
"""Sovereign Edge V2 draft: structural validation only, never authorization.

A valid document accounts for the declared logical sources and physical instances.
It does not prove inventory completeness, digest authenticity, migration, or recovery.
No file access, database access, or ledger mutation is performed.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from typing import Any

SCHEMA = "queen-califia-sovereign-edge-source-accountability-v2"
MIGRATION_SOURCES = frozenset({
    "primary-runtime-db", "sovereignty-audit-chain-db", "sovereignty-approvals-db",
    "incident-response-db", "auto-remediation-db", "evolution-db", "threat-intelligence-db",
})
DISPOSITION_SOURCES = frozenset({
    "vulnerability-scan-job-db", "live-scanner-db", "api-keys", "audit-log", "spki",
})
REQUIRED_SOURCES = MIGRATION_SOURCES | DISPOSITION_SOURCES
RENDER_PATH = "/opt/render/project/src/backend/data/qc_scans.db"
RENDER_LOSS = {
    "provider": "render",
    "former_path": RENDER_PATH,
    "verification_sha256": "525fe8cb364de1a63367758989c5c242232720237b45f21b24e41402221d0b12",
    "provider_evidence_sha256": "5a5423456c1a013c697a0685026a4ff13ce24852b4f43ce17a25934800b05c7e",
    "provider_response_date": "2026-08-24",
    "approval_scope": "historical-source-disposition-only",
    "human_disposition_approved": True,
    "provider_recovery_unavailable": True,
    "provider_correspondence_reviewed": True,
    "verification_path": "/srv/queen-califia/evidence/render-source-disposition/verification.json",
    "approval_statement": "Operator explicitly approves formal disposition of the unrecoverable Render historical source; verified_absent=false, captured=false, production_migration_verified=false, production_authorized=false.",
    "captured": False,
    "verified_absent": False,
    "production_migration_verified": False,
}
SHA = re.compile(r"[0-9a-f]{64}")


def exact_object(value: Any, fields: set[str], label: str) -> dict:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"{label}: unexpected or missing fields")
    return value


def digest(value: Any, label: str) -> None:
    if not isinstance(value, str) or not SHA.fullmatch(value) or value == "0" * 64:
        raise ValueError(f"{label}: invalid SHA-256 reference")


def validate(bundle: Any) -> dict:
    root = exact_object(bundle, {"schema", "version", "architecture", "inventory_evidence_sha256", "sources"}, "bundle")
    if root["schema"] != SCHEMA or type(root["version"]) is not int or root["version"] != 2 or root["architecture"] != "sovereign-edge":
        raise ValueError("unsupported evidence profile")
    digest(root["inventory_evidence_sha256"], "inventory")
    if not isinstance(root["sources"], list):
        raise ValueError("sources: expected array")
    reviewed_ref = hashlib.sha256(("render:" + RENDER_PATH).encode()).hexdigest()
    seen = set()
    loss_count = 0
    instance_count = 0
    for raw in root["sources"]:
        entry = exact_object(raw, {"logical_source", "instances"}, "source")
        name = entry["logical_source"]
        if not isinstance(name, str) or name not in REQUIRED_SOURCES or name in seen:
            raise ValueError("unknown or duplicate logical source")
        seen.add(name)
        instances = entry["instances"]
        if not isinstance(instances, list) or not instances:
            raise ValueError("source requires at least one declared instance")
        refs = set()
        for instance in instances:
            if not isinstance(instance, dict):
                raise ValueError("instance: expected object")
            outcome = instance.get("outcome")
            ref = instance.get("source_ref_sha256")
            digest(ref, "physical source reference")
            if ref in refs:
                raise ValueError("duplicate physical reference within logical source")
            refs.add(ref)
            instance_count += 1
            if ref == reviewed_ref and (name != "live-scanner-db" or outcome != "formally-dispositioned"):
                raise ValueError("reviewed loss reference cannot claim another source or outcome")
            base = {"source_ref_sha256", "outcome"}
            if outcome == "captured-and-verified":
                proof = "migration_verification_sha256" if name in MIGRATION_SOURCES else "disposition_verification_sha256"
                exact_object(instance, base | {"capture_sha256", proof}, "captured instance")
                digest(instance["capture_sha256"], "capture")
                digest(instance[proof], proof)
            elif outcome == "verified-absent":
                exact_object(instance, base | {"absence_verification_sha256", "review_sha256"}, "absent instance")
                digest(instance["absence_verification_sha256"], "absence verification")
                digest(instance["review_sha256"], "absence review")
            elif outcome == "formally-dispositioned":
                exact_object(instance, base | {"loss_evidence"}, "loss instance")
                if name != "live-scanner-db" or loss_count:
                    raise ValueError("loss disposition limited to the reviewed Render instance")
                if ref != reviewed_ref:
                    raise ValueError("loss source identity mismatch")
                loss = exact_object(instance["loss_evidence"], set(RENDER_LOSS), "loss evidence")
                if any(type(loss[k]) is not type(v) or loss[k] != v for k, v in RENDER_LOSS.items()):
                    raise ValueError("loss evidence mismatch")
                loss_count += 1
            else:
                raise ValueError("unsupported or unresolved source outcome")
    if seen != REQUIRED_SOURCES:
        raise ValueError("missing logical source")
    canonical = json.dumps(root, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    return {
        "schema_valid": True,
        "declared_logical_sources": len(seen),
        "declared_physical_instances": instance_count,
        "declared_reviewed_loss_instances": loss_count,
        "bundle_sha256": hashlib.sha256(canonical).hexdigest(),
        "inventory_completeness_verified": False,
        "original_evidence_verified": False,
        "production_authorized": False,
        "cutover_authorized": False,
        "ha_authorized": False,
        "legacy_storage_retirement_authorized": False,
    }


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def main() -> int:
    try:
        bundle = json.load(sys.stdin, object_pairs_hook=reject_duplicate_keys)
        print(json.dumps(validate(bundle), sort_keys=True))
    except (ValueError, TypeError, RecursionError):
        print("QC_SOURCE_ACCOUNTABILITY_SCHEMA=REJECTED", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
