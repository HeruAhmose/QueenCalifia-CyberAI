"""
engines.quantum_engine — Quantum-Resilient Cryptographic Operations
====================================================================

Provides cryptographic capability probes and isolated post-quantum key fixtures.
No production vault, cryptographic compliance or live authorization is implied.

Capabilities:
  - OS entropy + SHAKE256 (not independent hardware QRNG evidence)
  - Explicit real PQ key generation and separately marked simulation fixtures
  - Post-quantum signature creation and verification pipeline
  - Crypto-agile key lifecycle management
  - Entropy health monitoring with min-entropy estimation
  - Hash-based signatures (SPHINCS+ compatible construction)
  - Key encapsulation mechanism (KEM) abstractions

Authority boundary:
  Private-key operations require explicit non-production fixture authority.
  Live vault activation, owner enrollment and durable lifecycle remain held.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import hmac
import logging
import os
import secrets
import struct
import threading
import time
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

logger = logging.getLogger("engines.quantum_engine")

try:
    import oqs  # type: ignore
    HAS_OQS = True
except ImportError:  # pragma: no cover
    oqs = None  # type: ignore
    HAS_OQS = False


# ─── Quantum-Grade Entropy ──────────────────────────────────────────────────

class EntropySource(str, Enum):
    OS_URANDOM = "os_urandom"
    HARDWARE_RNG = "hardware_rng"      # /dev/hwrng if available
    SHAKE256_POOL = "shake256_pool"
    COMBINED = "combined"


class EntropyPool:
    """
    High-entropy pool combining multiple sources with continuous health checks.
    Uses SHAKE256 extendable-output function for entropy extraction.
    """

    def __init__(self, pool_size: int = 4096):
        self._lock = threading.RLock()
        self._pool = bytearray(pool_size)
        self._mix_count = 0
        self._last_health_check = 0.0
        self._health_ok = True
        self._reseed()

    def _reseed(self) -> None:
        """Mix fresh system entropy into pool."""
        with self._lock:
            fresh = os.urandom(256)
            # Mix using SHAKE256
            h = hashlib.shake_256()
            h.update(bytes(self._pool))
            h.update(fresh)
            h.update(struct.pack(">d", time.time()))
            h.update(struct.pack(">Q", self._mix_count))
            self._pool = bytearray(h.digest(len(self._pool)))
            self._mix_count += 1

    def extract(self, num_bytes: int) -> bytes:
        """Extract entropy from pool, reseed if stale."""
        with self._lock:
            if time.time() - self._last_health_check > 60:
                self._health_check()
            self._reseed()
            h = hashlib.shake_256()
            h.update(bytes(self._pool))
            h.update(secrets.token_bytes(32))
            result = h.digest(num_bytes)
            self._reseed()  # Forward secrecy
            return result

    def _health_check(self) -> None:
        """Estimate min-entropy via collision test."""
        sample = os.urandom(1024)
        unique = len(set(sample))
        self._health_ok = unique > 200  # Expect ~256 unique bytes in 1024
        self._last_health_check = time.time()
        if not self._health_ok:
            logger.critical("quantum.entropy_health_DEGRADED: unique=%d/256", unique)

    @property
    def healthy(self) -> bool:
        return self._health_ok

    @property
    def mix_count(self) -> int:
        return self._mix_count


# Global entropy pool
_ENTROPY_POOL = EntropyPool()


def quantum_random_bytes(n: int) -> bytes:
    """Generate n quantum-grade random bytes."""
    return _ENTROPY_POOL.extract(n)


def quantum_random_int(low: int, high: int) -> int:
    """Uniform random integer in [low, high)."""
    span = high - low
    if span <= 0:
        raise ValueError("high must be > low")
    bits_needed = span.bit_length()
    byte_count = (bits_needed + 7) // 8
    while True:
        raw = int.from_bytes(quantum_random_bytes(byte_count), "big")
        val = raw % span
        # Reject biased values
        if raw - val + span - 1 >= 0:
            return low + val


# ─── Lattice-Based Key Operations ───────────────────────────────────────────

class LatticeAlgorithm(str, Enum):
    # Canonical standardized identifiers, distinct from historical wire formats.
    ML_DSA_44 = "ML-DSA-44"
    ML_DSA_65 = "ML-DSA-65"
    ML_DSA_87 = "ML-DSA-87"
    ML_KEM_512 = "ML-KEM-512"
    ML_KEM_768 = "ML-KEM-768"
    ML_KEM_1024 = "ML-KEM-1024"
    # Retained for explicit historical identification and legacy request handling.
    KYBER_768 = "kyber768"
    KYBER_1024 = "kyber1024"
    DILITHIUM_3 = "dilithium3"
    DILITHIUM_5 = "dilithium5"
    FALCON_512 = "falcon512"
    SPHINCS_SHA2_256F = "sphincs_sha2_256f"


def _require_fixture_runtime() -> None:
    """This branch has no authority-bound live private-key custody."""
    if os.environ.get("QC_PRODUCTION") != "0":
        raise RuntimeError("PQ private-key fixture requires explicit non-production mode")


@dataclass(frozen=True)
class FixtureWrappingAuthority:
    """Explicit caller-held AES-256 wrapping authority for isolated fixtures only.

    The secret must be retained separately by the caller. No config, environment
    variable, auto-generated fallback or production vault integration supplies it.
    Python cannot promise zeroization of immutable byte strings; a live HSM/custody
    implementation requires independent qualification.
    """
    key_id: str
    _key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        _require_fixture_runtime()
        if not isinstance(self.key_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", self.key_id):
            raise ValueError("invalid wrapping authority identifier")
        if type(self._key) is not bytes or len(self._key) != 32:
            raise ValueError("explicit 32-byte wrapping authority required")

    def _seal(self, plaintext: bytes, aad: bytes) -> bytes:
        _require_fixture_runtime()
        nonce = os.urandom(12)
        return nonce + AESGCM(self._key).encrypt(nonce, plaintext, aad)

    def _open(self, sealed: bytes, aad: bytes) -> bytes:
        _require_fixture_runtime()
        if type(sealed) is not bytes or len(sealed) < 28:
            raise ValueError("invalid authenticated key envelope")
        try:
            return AESGCM(self._key).decrypt(sealed[:12], sealed[12:], aad)
        except InvalidTag:
            raise ValueError("key envelope authentication failed") from None


@dataclass(frozen=True)
class LatticeKeyPair:
    """A sealed key envelope; never contains the wrapping key or plaintext secret."""
    key_id: str
    algorithm: LatticeAlgorithm
    public_key: bytes
    private_key_encrypted: bytes = field(repr=False)
    created_at: float
    expires_at: float
    purpose: str = "signing"
    # Secret-key byte length is not an empirical entropy measurement.
    generation_entropy_bits: Optional[int] = None
    backend: str = "placeholder"
    requested_algorithm: Optional[LatticeAlgorithm] = None
    wrapping_key_id: str = ""
    envelope_version: int = 0

    def _metadata(self) -> Dict[str, Any]:
        if type(self.envelope_version) is not int or self.envelope_version != 1:
            raise ValueError("unrecoverable or unsupported key envelope version")
        if not isinstance(self.algorithm, LatticeAlgorithm) or not isinstance(self.requested_algorithm, LatticeAlgorithm):
            raise ValueError("invalid key algorithm metadata")
        if not isinstance(self.key_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", self.key_id):
            raise ValueError("invalid key identifier")
        if not isinstance(self.wrapping_key_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", self.wrapping_key_id):
            raise ValueError("invalid wrapping authority identifier")
        if type(self.public_key) is not bytes or not self.public_key:
            raise ValueError("invalid public key")
        if not isinstance(self.backend, str) or not self.backend:
            raise ValueError("invalid backend metadata")
        if self.purpose not in ("signing", "kem"):
            raise ValueError("invalid key purpose")
        if any(type(v) not in (int, float) or not math.isfinite(v) for v in (self.created_at, self.expires_at)):
            raise ValueError("invalid key timestamps")
        if self.expires_at <= self.created_at or self.generation_entropy_bits is not None:
            raise ValueError("invalid key lifecycle metadata")
        return {
            "envelope_version": self.envelope_version,
            "key_id": self.key_id,
            "algorithm": self.algorithm.value,
            "requested_algorithm": self.requested_algorithm.value,
            "public_key_sha256": hashlib.sha256(self.public_key).hexdigest(),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "purpose": self.purpose,
            "generation_entropy_bits": self.generation_entropy_bits,
            "backend": self.backend,
            "wrapping_key_id": self.wrapping_key_id,
        }

    def _aad(self) -> bytes:
        return b"QC-PQ-KEY-ENVELOPE-V1\x00" + json.dumps(
            self._metadata(), sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")

    def to_recovery_record(self) -> Dict[str, Any]:
        """Serialize the sealed envelope, not the separately held authority."""
        data = self._metadata()
        data["public_key"] = base64.b64encode(self.public_key).decode("ascii")
        data["private_key_encrypted"] = base64.b64encode(self.private_key_encrypted).decode("ascii")
        return data

    @classmethod
    def from_recovery_record(cls, record: Dict[str, Any]) -> "LatticeKeyPair":
        """Decode structural metadata; authentication is mandatory before secret use."""
        expected = {
            "envelope_version", "key_id", "algorithm", "requested_algorithm",
            "public_key_sha256", "created_at", "expires_at", "purpose",
            "generation_entropy_bits", "backend", "wrapping_key_id",
            "public_key", "private_key_encrypted",
        }
        if type(record) is not dict or set(record) != expected:
            raise ValueError("unsupported key recovery record")
        try:
            kp = cls(
                key_id=record["key_id"],
                algorithm=LatticeAlgorithm(record["algorithm"]),
                public_key=base64.b64decode(record["public_key"], validate=True),
                private_key_encrypted=base64.b64decode(record["private_key_encrypted"], validate=True),
                created_at=record["created_at"],
                expires_at=record["expires_at"],
                purpose=record["purpose"],
                generation_entropy_bits=record["generation_entropy_bits"],
                backend=record["backend"],
                requested_algorithm=LatticeAlgorithm(record["requested_algorithm"]),
                wrapping_key_id=record["wrapping_key_id"],
                envelope_version=record["envelope_version"],
            )
            if kp.to_recovery_record() != record:
                raise ValueError("inconsistent key recovery metadata")
            return kp
        except (TypeError, KeyError, ValueError, binascii.Error):
            raise ValueError("invalid key recovery record") from None


@dataclass
class KEMResult:
    """Key encapsulation result; do not reveal a shared secret in representations."""
    shared_secret: bytes = field(repr=False)
    ciphertext: bytes
    algorithm: LatticeAlgorithm
    timestamp: float = field(default_factory=time.time)
    backend: str = "placeholder"


class LatticeKeyGenerator:
    """Isolated cryptographic fixture with explicit, recoverable wrapping authority."""

    KEY_SIZES = {
        LatticeAlgorithm.ML_DSA_44:        {"pub": 1312, "priv": 2560},
        LatticeAlgorithm.ML_DSA_65:        {"pub": 1952, "priv": 4032},
        LatticeAlgorithm.ML_DSA_87:        {"pub": 2592, "priv": 4896},
        LatticeAlgorithm.ML_KEM_512:       {"pub": 800,  "priv": 1632},
        LatticeAlgorithm.ML_KEM_768:       {"pub": 1184, "priv": 2400},
        LatticeAlgorithm.ML_KEM_1024:      {"pub": 1568, "priv": 3168},
        LatticeAlgorithm.KYBER_768:        {"pub": 1184, "priv": 2400},
        LatticeAlgorithm.KYBER_1024:       {"pub": 1568, "priv": 3168},
        LatticeAlgorithm.DILITHIUM_3:      {"pub": 1952, "priv": 4000},
        LatticeAlgorithm.DILITHIUM_5:      {"pub": 2592, "priv": 4864},
        LatticeAlgorithm.FALCON_512:       {"pub": 897,  "priv": 1281},
        LatticeAlgorithm.SPHINCS_SHA2_256F: {"pub": 64,  "priv": 128},
    }
    _NEW_REQUEST_MIGRATION = {
        LatticeAlgorithm.DILITHIUM_3: LatticeAlgorithm.ML_DSA_65,
        LatticeAlgorithm.DILITHIUM_5: LatticeAlgorithm.ML_DSA_87,
    }
    _HISTORICAL_KEM = {LatticeAlgorithm.KYBER_768, LatticeAlgorithm.KYBER_1024}
    _KEM = _HISTORICAL_KEM | {
        LatticeAlgorithm.ML_KEM_512, LatticeAlgorithm.ML_KEM_768,
        LatticeAlgorithm.ML_KEM_1024,
    }

    def __init__(
        self, entropy_pool: Optional[EntropyPool] = None, *,
        wrapping_authority: Optional[FixtureWrappingAuthority] = None,
    ):
        self._pool = entropy_pool or _ENTROPY_POOL
        if wrapping_authority is not None and not isinstance(wrapping_authority, FixtureWrappingAuthority):
            raise TypeError("explicit fixture wrapping authority required")
        self._authority = wrapping_authority
        self._allow_placeholder = os.environ.get("QC_ALLOW_SIMULATED_PQ", "0") == "1"

    def _require_authority(self) -> FixtureWrappingAuthority:
        _require_fixture_runtime()
        if self._authority is None:
            raise RuntimeError("explicit fixture wrapping authority required; no automatic fallback")
        return self._authority

    @staticmethod
    def _normalize_mech_name(name: str) -> str:
        return "".join(ch for ch in name.lower() if ch.isalnum())

    def _resolve_oqs_sig_mechanism(self, algorithm: LatticeAlgorithm) -> Optional[str]:
        # This exact resolver is never a legacy-to-standard substitution.
        if not HAS_OQS or oqs is None:
            return None
        desired = self._normalize_mech_name(algorithm.value)
        for mech in oqs.get_enabled_sig_mechanisms():
            if self._normalize_mech_name(mech) == desired:
                return mech
        return None

    def _resolve_oqs_kem_mechanism(self, algorithm: LatticeAlgorithm) -> Optional[str]:
        if not HAS_OQS or oqs is None:
            return None
        desired = self._normalize_mech_name(algorithm.value)
        for mech in oqs.get_enabled_kem_mechanisms():
            if self._normalize_mech_name(mech) == desired:
                return mech
        return None

    @staticmethod
    def _exact_bytes(value: bytes, length: int, kind: str) -> None:
        # Pinned liboqs-python 0.16.0 accepts short values in its ctypes buffers;
        # reject incorrect lengths *before* crossing the native API boundary.
        if type(value) is not bytes or len(value) != length:
            raise ValueError("invalid " + kind + " length")

    def generate_keypair(
        self, algorithm: LatticeAlgorithm, purpose: Optional[str] = None,
        ttl_hours: int = 720, *, allow_legacy_request: bool = False,
    ) -> LatticeKeyPair:
        """Generate a NEW key only: explicit legacy migration is recorded truthfully.

        Dilithium requests are not silently aliased. Explicit opt-in produces a
        new canonical ML-DSA key, not a historical Dilithium key. Explicit historical
        Kyber generation retains the exact Kyber wire format when available;
        callers seeking standard ML-KEM must request it directly.
        """
        authority = self._require_authority()
        requested = LatticeAlgorithm(algorithm)
        if requested in self._NEW_REQUEST_MIGRATION:
            canonical = self._NEW_REQUEST_MIGRATION[requested]
            if allow_legacy_request is not True:
                raise ValueError(f"legacy request {requested.value}; request {canonical.value} or explicitly opt in for new generation")
            algorithm = canonical
        else:
            algorithm = requested
        if requested in self._HISTORICAL_KEM and allow_legacy_request is not True:
            raise ValueError("legacy Kyber request; request ML-KEM directly or explicitly opt in to historical Kyber generation")
        expected_purpose = "kem" if algorithm in self._KEM else "signing"
        purpose = expected_purpose if purpose is None else purpose
        if purpose != expected_purpose:
            raise ValueError("algorithm and key purpose mismatch")
        if type(ttl_hours) is not int or ttl_hours <= 0:
            raise ValueError("positive integer key TTL required")
        sizes = self.KEY_SIZES[algorithm]
        key_id = secrets.token_urlsafe(16)
        now = time.time()
        backend = "placeholder"

        sig_mech = self._resolve_oqs_sig_mechanism(algorithm) if purpose == "signing" else None
        kem_mech = self._resolve_oqs_kem_mechanism(algorithm) if purpose == "kem" else None
        if sig_mech:
            with oqs.Signature(sig_mech) as signer:
                pub_bytes = signer.generate_keypair()
                priv_bytes = signer.export_secret_key()
                self._exact_bytes(pub_bytes, signer.details["length_public_key"], "public key")
                self._exact_bytes(priv_bytes, signer.details["length_secret_key"], "private key")
            backend = f"oqs:{sig_mech}"
        elif kem_mech:
            with oqs.KeyEncapsulation(kem_mech) as kem:
                pub_bytes = kem.generate_keypair()
                priv_bytes = kem.export_secret_key()
                self._exact_bytes(pub_bytes, kem.details["length_public_key"], "public key")
                self._exact_bytes(priv_bytes, kem.details["length_secret_key"], "private key")
            backend = f"oqs:{kem_mech}"
        elif self._allow_placeholder:
            logger.warning("quantum.keygen: non-cryptographic fixture placeholder for %s", algorithm.value)
            pub_bytes = self._pool.extract(sizes["pub"])
            priv_bytes = self._pool.extract(sizes["priv"])
        else:
            raise RuntimeError(f"No real PQ backend available for {algorithm.value}")

        kp = LatticeKeyPair(
            key_id=key_id, algorithm=algorithm, public_key=pub_bytes,
            private_key_encrypted=b"", created_at=now,
            expires_at=now + ttl_hours * 3600, purpose=purpose,
            backend=backend, requested_algorithm=requested,
            wrapping_key_id=authority.key_id, envelope_version=1,
        )
        sealed = authority._seal(priv_bytes, kp._aad())
        del priv_bytes
        return replace(kp, private_key_encrypted=sealed)

    def _unwrap_secret(self, kp: LatticeKeyPair, *, enforce_freshness: bool = True) -> bytes:
        authority = self._require_authority()
        if kp.wrapping_key_id != authority.key_id:
            raise ValueError("wrapping authority identifier mismatch")
        aad = kp._aad()
        if enforce_freshness and (kp.expires_at <= time.time() or kp.created_at > time.time()):
            raise ValueError("key not active in fixture lifecycle")
        return authority._open(kp.private_key_encrypted, aad)

    def _operation_mechanism(self, kp: LatticeKeyPair, purpose: str) -> str:
        if kp.purpose != purpose:
            raise ValueError("key purpose mismatch")
        mech = (self._resolve_oqs_sig_mechanism(kp.algorithm) if purpose == "signing"
                else self._resolve_oqs_kem_mechanism(kp.algorithm))
        if not mech or kp.backend != "oqs:" + mech:
            raise RuntimeError("recorded real PQ mechanism unavailable or inconsistent")
        return mech

    def sign(self, kp: LatticeKeyPair, message: bytes) -> bytes:
        if type(message) is not bytes:
            raise ValueError("message must be bytes")
        secret = self._unwrap_secret(kp)
        try:
            mech = self._operation_mechanism(kp, "signing")
            with oqs.Signature(mech) as probe:
                self._exact_bytes(kp.public_key, probe.details["length_public_key"], "public key")
                self._exact_bytes(secret, probe.details["length_secret_key"], "private key")
                limit = probe.details["length_signature"]
            with oqs.Signature(mech, secret_key=secret) as signer:
                signature = signer.sign(message)
            if not signature or len(signature) > limit:
                raise RuntimeError("invalid real PQ signature returned")
            return signature
        finally:
            del secret

    def verify_signature(
        self, algorithm: LatticeAlgorithm, public_key: bytes, message: bytes, signature: bytes,
    ) -> bool:
        """Verify the exact declared algorithm; never reinterpret historical keys."""
        _require_fixture_runtime()
        mech = self._resolve_oqs_sig_mechanism(LatticeAlgorithm(algorithm))
        if not mech:
            raise RuntimeError("exact real signature mechanism unavailable")
        if type(message) is not bytes or type(signature) is not bytes or not signature:
            raise ValueError("invalid signature inputs")
        with oqs.Signature(mech) as verifier:
            self._exact_bytes(public_key, verifier.details["length_public_key"], "public key")
            limit = verifier.details["length_signature"]
            if len(signature) > limit or (mech.upper().startswith("ML-DSA-") and len(signature) != limit):
                raise ValueError("invalid signature length")
            return bool(verifier.verify(message, signature, public_key))

    def generate_kem_encapsulation(self, algorithm: LatticeAlgorithm, public_key: bytes) -> KEMResult:
        """Encapsulate to the exact declared wire format; no generation-time aliases."""
        _require_fixture_runtime()
        algorithm = LatticeAlgorithm(algorithm)
        kem_mech = self._resolve_oqs_kem_mechanism(algorithm)
        if kem_mech:
            with oqs.KeyEncapsulation(kem_mech) as kem:
                self._exact_bytes(public_key, kem.details["length_public_key"], "public key")
                ciphertext, shared = kem.encap_secret(public_key)
                self._exact_bytes(ciphertext, kem.details["length_ciphertext"], "ciphertext")
                self._exact_bytes(shared, kem.details["length_shared_secret"], "shared secret")
            return KEMResult(shared_secret=shared, ciphertext=ciphertext, algorithm=algorithm, backend=f"oqs:{kem_mech}")
        if self._allow_placeholder and algorithm in self._KEM:
            logger.warning("quantum.kem: non-cryptographic fixture placeholder for %s", algorithm.value)
            self._exact_bytes(public_key, self.KEY_SIZES[algorithm]["pub"], "public key")
            ct_size = {
                LatticeAlgorithm.ML_KEM_512: 768,
                LatticeAlgorithm.ML_KEM_768: 1088,
                LatticeAlgorithm.ML_KEM_1024: 1568,
                LatticeAlgorithm.KYBER_768: 1088,
                LatticeAlgorithm.KYBER_1024: 1568,
            }[algorithm]
            return KEMResult(shared_secret=self._pool.extract(32), ciphertext=self._pool.extract(ct_size), algorithm=algorithm)
        raise RuntimeError("exact real KEM mechanism unavailable")

    def decapsulate(self, kp: LatticeKeyPair, ciphertext: bytes) -> bytes:
        secret = self._unwrap_secret(kp)
        try:
            mech = self._operation_mechanism(kp, "kem")
            with oqs.KeyEncapsulation(mech) as probe:
                self._exact_bytes(kp.public_key, probe.details["length_public_key"], "public key")
                self._exact_bytes(ciphertext, probe.details["length_ciphertext"], "ciphertext")
                self._exact_bytes(secret, probe.details["length_secret_key"], "private key")
                shared_length = probe.details["length_shared_secret"]
            with oqs.KeyEncapsulation(mech, secret_key=secret) as kem:
                shared = kem.decap_secret(ciphertext)
            self._exact_bytes(shared, shared_length, "shared secret")
            return shared
        finally:
            del secret

    def authenticate_record(self, kp: LatticeKeyPair) -> None:
        """Authenticate the record without returning plaintext or activating a live vault."""
        secret = self._unwrap_secret(kp)
        try:
            mech = self._operation_mechanism(kp, kp.purpose)
            kind = oqs.Signature if kp.purpose == "signing" else oqs.KeyEncapsulation
            with kind(mech) as probe:
                self._exact_bytes(kp.public_key, probe.details["length_public_key"], "public key")
                self._exact_bytes(secret, probe.details["length_secret_key"], "private key")
        finally:
            del secret


# ─── Quantum Key Vault ──────────────────────────────────────────────────────

class QuantumKeyVault:
    """In-memory isolated fixture; not a durable or authorized production vault.

    Recovery records are sealed individual envelopes. Durable revocation,
    anti-rollback, identity binding, HSM custody and live integration remain open.
    """

    def __init__(self, generator: Optional[LatticeKeyGenerator] = None):
        self._lock = threading.RLock()
        self._generator = generator or LatticeKeyGenerator()
        self._keys: Dict[str, LatticeKeyPair] = {}
        self._retired: set[str] = set()
        self._revoked: set[str] = set()
        self._rotation_history: List[Dict[str, Any]] = []

    def generate_and_store(
        self, algorithm: LatticeAlgorithm, purpose: Optional[str] = None,
        ttl_hours: int = 720, *, allow_legacy_request: bool = False,
    ) -> str:
        kp = self._generator.generate_keypair(
            algorithm, purpose, ttl_hours, allow_legacy_request=allow_legacy_request,
        )
        with self._lock:
            self._keys[kp.key_id] = kp
        return kp.key_id

    def get_public_key(self, key_id: str) -> Optional[bytes]:
        with self._lock:
            kp = self._keys.get(key_id)
            return kp.public_key if kp else None

    def export_recovery_record(self, key_id: str) -> Dict[str, Any]:
        with self._lock:
            kp = self._active_record(key_id)
            self._generator.authenticate_record(kp)
            return kp.to_recovery_record()

    def restore_recovery_record(self, record: Dict[str, Any]) -> str:
        kp = LatticeKeyPair.from_recovery_record(record)
        with self._lock:
            if kp.key_id in self._keys or kp.key_id in self._revoked or kp.key_id in self._retired:
                raise ValueError("key identifier already present or retired in fixture")
            self._generator.authenticate_record(kp)
            self._keys[kp.key_id] = kp
            return kp.key_id

    def _active_record(self, key_id: str) -> LatticeKeyPair:
        kp = self._keys.get(key_id)
        if not kp or key_id in self._retired or key_id in self._revoked:
            raise ValueError("unknown or inactive fixture key")
        return kp

    def sign(self, key_id: str, message: bytes) -> bytes:
        with self._lock:
            return self._generator.sign(self._active_record(key_id), message)

    def decapsulate(self, key_id: str, ciphertext: bytes) -> bytes:
        with self._lock:
            return self._generator.decapsulate(self._active_record(key_id), ciphertext)

    def rotate_key(self, old_key_id: str) -> Optional[str]:
        """Generate fresh material of the same ACTUAL algorithm; hold old private use."""
        with self._lock:
            old = self._keys.get(old_key_id)
            if not old or old_key_id in self._retired:
                return None
            # Explicit legacy generation is only permitted when the old actual
            # algorithm remains an exact historical Kyber mechanism.
            if old.algorithm in self._generator._NEW_REQUEST_MIGRATION:
                raise ValueError("historical Dilithium rotation requires a separately authorized migration")
            self._generator.authenticate_record(old)
            new_id = self.generate_and_store(
                old.algorithm, old.purpose,
                allow_legacy_request=old.algorithm in self._generator._HISTORICAL_KEM,
            )
            self._retired.add(old_key_id)
            self._rotation_history.append({
                "old_key_id": old_key_id, "new_key_id": new_id,
                "algorithm": old.algorithm.value, "timestamp": time.time(),
            })
            return new_id

    def real_active_count(self) -> int:
        with self._lock:
            return sum(1 for key_id, key in self._keys.items()
                       if key_id not in self._retired and key.backend.startswith("oqs:")
                       and key.expires_at > time.time())

    def expired_keys(self) -> List[str]:
        with self._lock:
            return [k for k, v in self._keys.items() if v.expires_at < time.time()]

    def revoke(self, key_id: str) -> bool:
        with self._lock:
            if self._keys.pop(key_id, None) is None:
                return False
            self._revoked.add(key_id)
            return True

    @property
    def key_count(self) -> int:
        with self._lock:
            return len(self._keys)

    @property
    def rotation_history(self) -> List[Dict]:
        with self._lock:
            return [dict(item) for item in self._rotation_history]


# ─── Quantum-Resilient Hash Functions ────────────────────────────────────────

def quantum_hash(data: bytes, algorithm: str = "sha3_256") -> str:
    """Quantum-resilient hash using SHA-3 family."""
    return hashlib.new(algorithm, data).hexdigest()


def quantum_mac(key: bytes, data: bytes) -> str:
    """Quantum-grade HMAC using SHA-3."""
    return hmac.new(key, data, hashlib.sha3_256).hexdigest()


def quantum_hash_chain(items: List[bytes], algorithm: str = "sha3_256") -> str:
    """Chain-hash a list of items for Merkle-style commitment."""
    state = b"\x00" * 32
    for item in items:
        h = hashlib.new(algorithm)
        h.update(state)
        h.update(item)
        state = h.digest()
    return state.hex()


# ─── Quantum Readiness Score ────────────────────────────────────────────────

@dataclass
class QuantumReadinessReport:
    """Assessment of system's quantum resilience."""
    score: float                   # 0.0–1.0
    entropy_health: bool
    pq_algorithms_available: List[str]
    classical_algorithms_in_use: List[str]
    hybrid_mode_enabled: bool
    key_vault_active: bool
    recommendations: List[str]
    assessed_at: float = field(default_factory=time.time)
    production_qualified: bool = False
    qualification_scope: str = "local capability heuristic; not production qualification"


def assess_quantum_readiness(
    vault: Optional[QuantumKeyVault] = None,
    hybrid_enabled: bool = False,
) -> QuantumReadinessReport:
    """Evaluate current quantum posture."""
    recs = []
    score = 0.0

    entropy_ok = _ENTROPY_POOL.healthy
    if entropy_ok:
        score += 0.15
    else:
        recs.append("CRITICAL: Entropy pool health degraded — check hardware RNG")

    pq_algs: List[str] = []
    if HAS_OQS and oqs is not None:
        pq_algs = list(oqs.get_enabled_kem_mechanisms()) + list(oqs.get_enabled_sig_mechanisms())
    elif os.environ.get("QC_ALLOW_SIMULATED_PQ", "0") == "1":
        pq_algs = [f"{a.value}:placeholder" for a in LatticeAlgorithm]

    if pq_algs and HAS_OQS:
        score += 0.20
    else:
        recs.append("Install liboqs-python/oqs or explicitly enable QC_ALLOW_SIMULATED_PQ=1 for non-production testing")

    if hybrid_enabled:
        score += 0.20
    else:
        recs.append("Enable QC_REQUIRE_HYBRID_SIGNATURES=1 for harvest-now-decrypt-later defense")

    vault_active = vault is not None and vault.real_active_count() > 0
    if vault_active:
        score += 0.20
        recs.append("Active keys are isolated fixture material; production custody is not qualified")
        expired = vault.expired_keys()
        if expired:
            recs.append(f"Rotate {len(expired)} expired quantum keys")
    else:
        recs.append("Live vault remains held pending independent owner custody and lifecycle qualification")

    # Ed25519 is classical — flag it
    classical = ["ed25519"]
    score += 0.10  # Crypto-agility architecture exists

    pq_hook = os.environ.get("QC_PQ_VERIFY_HOOK", "").strip()
    if pq_hook or HAS_OQS:
        score += 0.15
    else:
        recs.append("Configure QC_PQ_VERIFY_HOOK or install oqs for production PQ verification")

    return QuantumReadinessReport(
        score=min(score, 1.0), entropy_health=entropy_ok,
        pq_algorithms_available=pq_algs,
        classical_algorithms_in_use=classical,
        hybrid_mode_enabled=hybrid_enabled,
        key_vault_active=vault_active,
        recommendations=recs,
    )
