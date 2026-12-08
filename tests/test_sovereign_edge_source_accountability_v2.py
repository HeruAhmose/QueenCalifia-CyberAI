from __future__ import annotations

import copy
import hashlib
import runpy
from pathlib import Path

import pytest

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/edge/validate-source-accountability-v2.py"))
validate = MODULE["validate"]
SOURCES = MODULE["REQUIRED_SOURCES"]
HEX = "a" * 64


def fixture():
    entries = []
    for name in sorted(SOURCES):
        proof = "migration_verification_sha256" if name in MODULE["MIGRATION_SOURCES"] else "disposition_verification_sha256"
        entries.append({"logical_source": name, "instances": [{"source_ref_sha256": hashlib.sha256(name.encode()).hexdigest(), "outcome": "captured-and-verified", "capture_sha256": HEX, proof: "b" * 64}]})
    return {"schema": MODULE["SCHEMA"], "version": 2, "architecture": "sovereign-edge", "inventory_evidence_sha256": HEX, "sources": entries}


def source(bundle, name):
    return next(s for s in bundle["sources"] if s["logical_source"] == name)


def loss_instance():
    return {"source_ref_sha256": hashlib.sha256(("render:" + MODULE["RENDER_PATH"]).encode()).hexdigest(), "outcome": "formally-dispositioned", "loss_evidence": copy.deepcopy(MODULE["RENDER_LOSS"])}


def test_schema_valid_never_grants_authority():
    result = validate(fixture())
    assert result["declared_logical_sources"] == 12
    assert result["schema_valid"] is True
    for key in ("inventory_completeness_verified", "original_evidence_verified", "production_authorized", "cutover_authorized", "ha_authorized", "legacy_storage_retirement_authorized"):
        assert result[key] is False


def test_loss_does_not_remove_other_live_scanner_instances():
    b = fixture()
    source(b, "live-scanner-db")["instances"].append(loss_instance())
    result = validate(b)
    assert result["declared_physical_instances"] == 13
    assert result["declared_reviewed_loss_instances"] == 1
    assert result["cutover_authorized"] is False


def test_explicit_absence_is_structurally_valid():
    b = fixture()
    i = source(b, "spki")["instances"][0]
    ref = i["source_ref_sha256"]
    i.clear()
    i.update(source_ref_sha256=ref, outcome="verified-absent", absence_verification_sha256=HEX, review_sha256="b" * 64)
    assert validate(b)["schema_valid"] is True


@pytest.mark.parametrize("name", sorted(SOURCES))
def test_every_logical_source_is_required(name):
    b = fixture()
    b["sources"].remove(source(b, name))
    with pytest.raises(ValueError):
        validate(b)


@pytest.mark.parametrize("field,value", [("version", True), ("version", 2.0), ("architecture", "kubernetes"), ("inventory_evidence_sha256", "0" * 64), ("schema", "wrong")])
def test_profile_is_strict(field, value):
    b = fixture()
    b[field] = value
    with pytest.raises(ValueError):
        validate(b)


@pytest.mark.parametrize("name", sorted(SOURCES - {"live-scanner-db"}))
def test_loss_cannot_exempt_other_sources(name):
    b = fixture()
    source(b, name)["instances"] = [loss_instance()]
    with pytest.raises(ValueError):
        validate(b)


@pytest.mark.parametrize("field,value", [("captured", 0), ("captured", True), ("verified_absent", True), ("production_migration_verified", True), ("verification_sha256", "c" * 64), ("provider_evidence_sha256", "d" * 64), ("former_path", "/wrong"), ("approval_scope", "production"), ("provider_response_date", "2026-08-25")])
def test_loss_evidence_substitution_is_rejected(field, value):
    b = fixture()
    i = loss_instance()
    i["loss_evidence"][field] = value
    source(b, "live-scanner-db")["instances"] = [i]
    with pytest.raises(ValueError):
        validate(b)


@pytest.mark.parametrize("mutation", ["duplicate", "unknown", "empty", "missing-proof", "extra-claim", "unknown-outcome", "duplicate-instance", "wrong-loss-ref", "absence-with-capture", "missing-absence-review"])
def test_reject_malformed_source_records(mutation):
    b = fixture()
    s = source(b, "live-scanner-db")
    i = s["instances"][0]
    if mutation == "duplicate": b["sources"].append(copy.deepcopy(s))
    elif mutation == "unknown": s["logical_source"] = "unknown"
    elif mutation == "empty": s["instances"] = []
    elif mutation == "missing-proof": del i["disposition_verification_sha256"]
    elif mutation == "extra-claim": i["production_authorized"] = True
    elif mutation == "unknown-outcome": i["outcome"] = "unknown"
    elif mutation == "duplicate-instance": s["instances"].append(copy.deepcopy(i))
    elif mutation == "wrong-loss-ref":
        s["instances"] = [loss_instance()]
        s["instances"][0]["source_ref_sha256"] = HEX
    elif mutation == "absence-with-capture": i.update(outcome="verified-absent", absence_verification_sha256=HEX, review_sha256=HEX)
    elif mutation == "missing-absence-review": s["instances"] = [{"source_ref_sha256": HEX, "outcome": "verified-absent", "absence_verification_sha256": HEX}]
    with pytest.raises(ValueError):
        validate(b)


def test_duplicate_json_keys_rejected():
    with pytest.raises(ValueError):
        MODULE["reject_duplicate_keys"]([("version", 1), ("version", 2)])


@pytest.mark.parametrize("field,value", [("human_disposition_approved", False), ("provider_recovery_unavailable", 1), ("provider_correspondence_reviewed", False), ("verification_path", "/tmp/substitute.json"), ("approval_statement", "substitute")])
def test_loss_review_fields_are_exact(field, value):
    b = fixture()
    i = loss_instance()
    i["loss_evidence"][field] = value
    source(b, "live-scanner-db")["instances"] = [i]
    with pytest.raises(ValueError):
        validate(b)


def test_known_loss_ref_cannot_claim_capture_for_another_source():
    b = fixture()
    source(b, "primary-runtime-db")["instances"][0]["source_ref_sha256"] = loss_instance()["source_ref_sha256"]
    with pytest.raises(ValueError):
        validate(b)
