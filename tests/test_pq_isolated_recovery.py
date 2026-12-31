"""Actual-library qualification of sealed synthetic key fixtures; never production."""
from __future__ import annotations

import ast
import base64
import dataclasses
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from engines.quantum_engine import (
    HAS_OQS, FixtureWrappingAuthority, LatticeAlgorithm as A,
    LatticeKeyGenerator, LatticeKeyPair, QuantumKeyVault, assess_quantum_readiness,
)

real_pq = pytest.mark.skipif(not HAS_OQS, reason="requires real installed OQS library")


@pytest.fixture
def isolated(monkeypatch):
    monkeypatch.setenv("QC_PRODUCTION", "0")
    monkeypatch.setenv("QC_ALLOW_SIMULATED_PQ", "0")
    key = secrets.token_bytes(32)
    authority = FixtureWrappingAuthority("test-isolated-authority", key)
    return key, authority, LatticeKeyGenerator(wrapping_authority=authority)


def test_explicit_wrapping_authority_required(monkeypatch):
    monkeypatch.setenv("QC_PRODUCTION", "0")
    with pytest.raises(RuntimeError, match="explicit fixture wrapping authority"):
        LatticeKeyGenerator().generate_keypair(A.ML_DSA_65)
    with pytest.raises(ValueError, match="32-byte"):
        FixtureWrappingAuthority("test", b"short")
    with pytest.raises(ValueError, match="identifier"):
        FixtureWrappingAuthority("", secrets.token_bytes(32))


def test_production_and_unset_runtime_fail_closed(monkeypatch, isolated):
    _, authority, generator = isolated
    for mode in ("1", "true", ""):
        monkeypatch.setenv("QC_PRODUCTION", mode)
        with pytest.raises(RuntimeError, match="non-production"):
            FixtureWrappingAuthority("test", secrets.token_bytes(32))
        with pytest.raises(RuntimeError, match="non-production"):
            generator.generate_keypair(A.ML_DSA_65)
    monkeypatch.delenv("QC_PRODUCTION")
    with pytest.raises(RuntimeError, match="non-production"):
        generator.generate_keypair(A.ML_DSA_65)


@real_pq
@pytest.mark.parametrize("algorithm,legacy,native,size", [
    (A.ML_DSA_65, A.DILITHIUM_3, "ML-DSA-65", 1952),
    (A.ML_DSA_87, A.DILITHIUM_5, "ML-DSA-87", 2592),
])
def test_new_generation_canonical_and_explicit_legacy_request(isolated, algorithm, legacy, native, size):
    _, _, g = isolated
    new = g.generate_keypair(algorithm)
    assert new.algorithm is algorithm and new.requested_algorithm is algorithm
    assert new.backend == "oqs:" + native and len(new.public_key) == size
    assert new.generation_entropy_bits is None
    with pytest.raises(ValueError, match="legacy request"):
        g.generate_keypair(legacy)
    migrated = g.generate_keypair(legacy, allow_legacy_request=True)
    assert migrated.algorithm is algorithm and migrated.requested_algorithm is legacy
    assert migrated.backend == "oqs:" + native and len(migrated.public_key) == size
    signature = g.sign(migrated, b"fixture")
    assert g.verify_signature(algorithm, migrated.public_key, b"fixture", signature)
    # A historical identifier must not resolve to new standard material.
    if g._resolve_oqs_sig_mechanism(legacy) is None:
        with pytest.raises(RuntimeError, match="exact real signature"):
            g.verify_signature(legacy, migrated.public_key, b"fixture", signature)
    else:
        assert not g.verify_signature(legacy, migrated.public_key, b"fixture", signature)


@real_pq
@pytest.mark.parametrize("alg", [A.ML_DSA_65, A.ML_DSA_87, A.FALCON_512])
def test_real_sign_verify_message_and_signature_tamper(isolated, alg):
    _, _, g = isolated
    kp = g.generate_keypair(alg)
    assert kp.backend.startswith("oqs:")
    msg = b"fixture only"
    sig = g.sign(kp, msg)
    assert g.verify_signature(alg, kp.public_key, msg, sig)
    assert not g.verify_signature(alg, kp.public_key, b"tampered", sig)
    bad = bytes([sig[0] ^ 1]) + sig[1:]
    assert not g.verify_signature(alg, kp.public_key, msg, bad)


@real_pq
@pytest.mark.parametrize("alg", [A.ML_DSA_65, A.ML_DSA_87])
def test_native_signature_wrong_length_denied(isolated, alg, monkeypatch):
    _, _, g = isolated
    kp = g.generate_keypair(alg)
    sig = g.sign(kp, b"fixture")
    import oqs
    def forbidden(*args, **kwargs):
        pytest.fail("malformed public key/signature crossed the native verify boundary")
    monkeypatch.setattr(oqs.Signature, "verify", forbidden)
    for key in (b"", b"x", kp.public_key[:-1], kp.public_key + b"x"):
        with pytest.raises(ValueError, match="public key length"):
            g.verify_signature(alg, key, b"fixture", sig)
    for bad in (sig[1:], sig + b"x"):
        with pytest.raises(ValueError, match="signature length"):
            g.verify_signature(alg, kp.public_key, b"fixture", bad)


@real_pq
@pytest.mark.parametrize("alg,legacy", [(A.ML_KEM_768, False), (A.ML_KEM_1024, False), (A.KYBER_768, True)])
def test_real_kem_roundtrip_distinct_wire_identifiers(isolated, alg, legacy):
    _, _, g = isolated
    if legacy:
        with pytest.raises(ValueError, match="legacy Kyber"):
            g.generate_keypair(alg)
    kp = g.generate_keypair(alg, allow_legacy_request=legacy)
    assert kp.algorithm is alg and kp.requested_algorithm is alg
    expected = "Kyber768" if legacy else alg.value
    assert kp.backend == "oqs:" + expected
    result = g.generate_kem_encapsulation(alg, kp.public_key)
    assert result.algorithm is alg and result.backend == kp.backend
    assert hmac.compare_digest(g.decapsulate(kp, result.ciphertext), result.shared_secret)
    # KEM implicit rejection intentionally yields a different secret (or rejects);
    # it is not an authentication oracle for same-length altered ciphertext.
    changed = bytes([result.ciphertext[0] ^ 1]) + result.ciphertext[1:]
    try:
        mismatch = not hmac.compare_digest(g.decapsulate(kp, changed), result.shared_secret)
    except RuntimeError:
        mismatch = True
    assert mismatch


@real_pq
def test_native_kem_wrong_length_denied(isolated, monkeypatch):
    _, _, g = isolated
    kp = g.generate_keypair(A.ML_KEM_768)
    result = g.generate_kem_encapsulation(A.ML_KEM_768, kp.public_key)
    import oqs
    def forbidden(*args, **kwargs):
        pytest.fail("malformed public key/ciphertext crossed the native KEM boundary")
    monkeypatch.setattr(oqs.KeyEncapsulation, "encap_secret", forbidden)
    monkeypatch.setattr(oqs.KeyEncapsulation, "decap_secret", forbidden)
    for key in (b"", b"x", kp.public_key[:-1], kp.public_key + b"x"):
        with pytest.raises(ValueError, match="public key length"):
            g.generate_kem_encapsulation(A.ML_KEM_768, key)
    for ct in (b"", b"x", result.ciphertext[:-1], result.ciphertext + b"x"):
        with pytest.raises(ValueError, match="ciphertext length"):
            g.decapsulate(kp, ct)


@real_pq
@pytest.mark.parametrize("algorithm,kind", [(A.ML_DSA_65, "signature"), (A.ML_KEM_768, "kem")])
def test_authenticated_malformed_secret_denied_before_native_import(isolated, algorithm, kind, monkeypatch):
    import oqs
    _, authority, g = isolated
    kp = g.generate_keypair(algorithm)
    if kind == "signature":
        native = oqs.Signature
        native_type = "Signature"
        def operation(candidate):
            return g.sign(candidate, b"fixture")
    else:
        native = oqs.KeyEncapsulation
        native_type = "KeyEncapsulation"
        result = g.generate_kem_encapsulation(algorithm, kp.public_key)
        def operation(candidate):
            return g.decapsulate(candidate, result.ciphertext)
    with native(algorithm.value) as probe:
        n = probe.details["length_secret_key"]
    def constructor(mech, *args, **kwargs):
        if args or "secret_key" in kwargs:
            pytest.fail("malformed secret key crossed the native constructor boundary")
        return native(mech, *args, **kwargs)
    monkeypatch.setattr(oqs, native_type, constructor)
    # Deliberately create authenticated *synthetic malformed* envelopes to
    # exercise the deepest length guard, not just AES-GCM tamper detection.
    for length in (0, 1, n-1, n+1):
        sealed = authority._seal(bytes(length), kp._aad())
        candidate = dataclasses.replace(kp, private_key_encrypted=sealed)
        with pytest.raises(ValueError, match="private key length"):
            operation(candidate)


@real_pq
def test_wrong_purpose_denied(isolated):
    _, _, g = isolated
    for alg, purpose in ((A.ML_KEM_768, "signing"), (A.ML_DSA_65, "kem")):
        with pytest.raises(ValueError, match="purpose mismatch"):
            g.generate_keypair(alg, purpose=purpose)
    with pytest.raises(ValueError, match="purpose mismatch"):
        g.sign(g.generate_keypair(A.ML_KEM_768), b"fixture")
    with pytest.raises(ValueError, match="purpose mismatch"):
        g.decapsulate(g.generate_keypair(A.ML_DSA_65), b"fixture")


@real_pq
def test_restart_recover_without_plaintext_export(isolated):
    key, authority, g = isolated
    original = QuantumKeyVault(g)
    sig_id = original.generate_and_store(A.ML_DSA_65)
    kem_id = original.generate_and_store(A.ML_KEM_768)
    sig_record = json.loads(json.dumps(original.export_recovery_record(sig_id)))
    kem_record = json.loads(json.dumps(original.export_recovery_record(kem_id)))
    public = original.get_public_key(sig_id)
    result = g.generate_kem_encapsulation(A.ML_KEM_768, original.get_public_key(kem_id))
    # Explicit new object and independently supplied authority, no original vault.
    restored_gen = LatticeKeyGenerator(
        wrapping_authority=FixtureWrappingAuthority(authority.key_id, key),
    )
    restored = QuantumKeyVault(restored_gen)
    assert restored.restore_recovery_record(sig_record) == sig_id
    assert restored.restore_recovery_record(kem_record) == kem_id
    sig = restored.sign(sig_id, b"recovered")
    assert restored_gen.verify_signature(A.ML_DSA_65, public, b"recovered", sig)
    assert hmac.compare_digest(restored.decapsulate(kem_id, result.ciphertext), result.shared_secret)
    assert "_key" not in sig_record and "private_key" not in sig_record
    assert base64.b64encode(key).decode() not in json.dumps(sig_record)
    with pytest.raises(ValueError, match="already present"):
        restored.restore_recovery_record(sig_record)


@real_pq
@pytest.mark.skipif(os.environ.get("QC_NATIVE_SCOPE") != "pq", reason="real child process requires contained native PQ job")
def test_fresh_process_recovers_two_sealed_records(isolated):
    key, authority, g = isolated
    vault = QuantumKeyVault(g)
    sid = vault.generate_and_store(A.ML_DSA_65)
    kid = vault.generate_and_store(A.ML_KEM_768)
    result = g.generate_kem_encapsulation(A.ML_KEM_768, vault.get_public_key(kid))
    # Ephemeral synthetic fixture transport through anonymous stdin only.
    # Never a git file, command argument, environment value, or log record.
    material = {
        "authority_id": authority.key_id,
        "authority_key": base64.b64encode(key).decode(),
        "signature_record": vault.export_recovery_record(sid),
        "kem_record": vault.export_recovery_record(kid),
        "kem_ct": base64.b64encode(result.ciphertext).decode(),
        "shared": base64.b64encode(result.shared_secret).decode(),
    }
    child = """
import base64, hmac, json, sys
import qc_native_pytest_guard as guard
guard.pytest_configure(None)
from engines.quantum_engine import FixtureWrappingAuthority, LatticeKeyGenerator, QuantumKeyVault, LatticeAlgorithm as A
data = json.load(sys.stdin)
g = LatticeKeyGenerator(wrapping_authority=FixtureWrappingAuthority(data['authority_id'], base64.b64decode(data['authority_key'])))
v = QuantumKeyVault(g)
s = v.restore_recovery_record(data['signature_record'])
k = v.restore_recovery_record(data['kem_record'])
assert g.verify_signature(A.ML_DSA_65, v.get_public_key(s), b'fresh-process', v.sign(s, b'fresh-process'))
assert hmac.compare_digest(v.decapsulate(k, base64.b64decode(data['kem_ct'])), base64.b64decode(data['shared']))
assert not guard.DENIED
print('QC_PQ_FRESH_PROCESS_RECOVERY=PASS')
"""
    run = subprocess.run(
        [sys.executable, "-c", child], input=json.dumps(material),
        capture_output=True, text=True, timeout=30, check=False,
    )
    if run.returncode != 0:
        pytest.fail("contained recovery subprocess failed (diagnostics withheld to protect fixture material)")
    assert "QC_PQ_FRESH_PROCESS_RECOVERY=PASS" in run.stdout


@real_pq
def test_missing_wrong_authority_and_tamper_denied(isolated):
    _, authority, g = isolated
    kp = g.generate_keypair(A.ML_DSA_65)
    for bad_generator, err in [
        (LatticeKeyGenerator(), RuntimeError),
        (LatticeKeyGenerator(wrapping_authority=FixtureWrappingAuthority("other", secrets.token_bytes(32))), ValueError),
        (LatticeKeyGenerator(wrapping_authority=FixtureWrappingAuthority(authority.key_id, secrets.token_bytes(32))), ValueError),
    ]:
        with pytest.raises(err):
            bad_generator.sign(kp, b"fixture")
    changed = bytes([kp.private_key_encrypted[0] ^ 1]) + kp.private_key_encrypted[1:]
    edits = [
        {"private_key_encrypted": changed},
        {"private_key_encrypted": kp.private_key_encrypted[:-1]},
        {"algorithm": A.DILITHIUM_3},
        {"requested_algorithm": A.DILITHIUM_3},
        {"backend": "oqs:Dilithium3"},
        {"purpose": "kem"},
        {"key_id": "changed"},
        {"expires_at": kp.expires_at + 20},
        {"created_at": kp.created_at - 5},
        {"public_key": bytes([kp.public_key[0] ^ 1]) + kp.public_key[1:]},
        {"wrapping_key_id": "other"},
        {"envelope_version": 0},
    ]
    for edit in edits:
        with pytest.raises(ValueError):
            g.sign(dataclasses.replace(kp, **edit), b"fixture")
    expired = dataclasses.replace(kp, created_at=time.time() - 60, expires_at=time.time() - 30)
    with pytest.raises(ValueError):
        g.sign(expired, b"fixture")


@real_pq
def test_historical_or_unsealed_record_never_reinterpreted(isolated):
    _, _, g = isolated
    kp = g.generate_keypair(A.ML_DSA_65)
    legacy_record = dataclasses.replace(
        kp, algorithm=A.DILITHIUM_3, requested_algorithm=A.DILITHIUM_3,
        backend="oqs:Dilithium3", envelope_version=0, wrapping_key_id="",
    )
    with pytest.raises(ValueError):
        g.sign(legacy_record, b"fixture")
    record = kp.to_recovery_record()
    record["algorithm"] = A.DILITHIUM_3.value
    with pytest.raises(ValueError):
        QuantumKeyVault(g).restore_recovery_record(record)
    old = kp.to_recovery_record()
    del old["envelope_version"]
    with pytest.raises(ValueError):
        QuantumKeyVault(g).restore_recovery_record(old)


@real_pq
def test_rotate_retire_and_revoke_in_fixture_only(isolated):
    _, _, g = isolated
    vault = QuantumKeyVault(g)
    old = vault.generate_and_store(A.DILITHIUM_3, allow_legacy_request=True)
    old_public = vault.get_public_key(old)
    old_record = vault.export_recovery_record(old)
    new = vault.rotate_key(old)
    assert new and new != old
    assert vault.key_count == 2 and len(vault.rotation_history) == 1
    assert vault.rotation_history[0]["algorithm"] == A.ML_DSA_65.value
    assert vault.get_public_key(old) == old_public
    with pytest.raises(ValueError, match="inactive"):
        vault.sign(old, b"fixture")
    assert g.verify_signature(A.ML_DSA_65, vault.get_public_key(new), b"fixture", vault.sign(new, b"fixture"))
    assert vault.revoke(old)
    with pytest.raises(ValueError, match="already present or retired"):
        vault.restore_recovery_record(old_record)
    report = assess_quantum_readiness(vault)
    assert report.production_qualified is False
    assert "not production qualification" in report.qualification_scope


def test_cli_keygen_path_is_held_without_bootstrap(monkeypatch, capsys):
    import engines.quantum_engine as q

    def forbidden(*args, **kwargs):
        pytest.fail("CLI must not invoke key generation")

    monkeypatch.setattr(q.LatticeKeyGenerator, "generate_keypair", forbidden)
    root = Path(__file__).resolve().parents[1]
    module = ast.parse((root / "cli.py").read_text())
    fn = next(node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == "cmd_quantum")
    ns = {"print_section": lambda label: None}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "cli-quantum-fixture", "exec"), ns)
    ns["cmd_quantum"](SimpleNamespace(keygen=True))
    out = capsys.readouterr().out
    assert "Production vault: HELD" in out
    assert "Key generation denied" in out
    assert "not qualification" in out


def test_gateway_private_routes_remain_held():
    root = Path(__file__).resolve().parents[1]
    module = ast.parse((root / "api/gateway.py").read_text())
    names = {"api_quantum_readiness", "api_quantum_keygen", "api_quantum_vault"}
    found = [node for node in ast.walk(module) if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in found} == names
    for node in found:
        literals = {x.value for x in ast.walk(node) if isinstance(x, ast.Constant)}
        assert "quantum_vault_unqualified" in literals and 503 in literals
        assert not any(isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute)
                       and x.func.attr in ("generate_keypair", "generate_and_store") for x in ast.walk(node))
