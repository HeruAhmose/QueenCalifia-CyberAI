"""Private, evidence-bound model artifact lifecycle (no model or network I/O).

The caller owns the SQLite connection and the artifact bytes/stream. Nothing here
starts a learner, loads a model, mounts an HTTP route, or authorizes production.
A trusted integration must authenticate trainer/evaluator/reviewer identities,
independently verify evidence, and resolve bytes from an authorized artifact store.
The registry only selects a reviewed *private candidate*; it is not an inference
or production deployment controller.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import math
import re
import sqlite3
from typing import BinaryIO, Mapping

_SCOPE = "finite-reviewed-private-benchmark"
_METRICS = frozenset((
    "answer_exact", "evidence_exact", "joint_exact", "evidence_precision",
    "evidence_recall", "retention_exact", "neutral_exact",
))
_SHA = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_MAX_COUNT = 10_000_000
_MAX_CHUNK = 1024 * 1024

_SCHEMA = """
CREATE TABLE IF NOT EXISTS qc_model_artifacts (
    version TEXT PRIMARY KEY, artifact_sha256 TEXT NOT NULL,
    artifact_bytes INTEGER NOT NULL CHECK(artifact_bytes > 0),
    trainer TEXT NOT NULL, training_manifest_sha256 TEXT NOT NULL,
    source_model_sha256 TEXT NOT NULL, descriptor_json TEXT NOT NULL,
    descriptor_sha256 TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS qc_model_suites (
    suite_sha256 TEXT PRIMARY KEY, suite_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS qc_model_evaluations (
    receipt_sha256 TEXT PRIMARY KEY, version TEXT NOT NULL,
    suite_sha256 TEXT NOT NULL, evaluator TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    FOREIGN KEY(version) REFERENCES qc_model_artifacts(version),
    FOREIGN KEY(suite_sha256) REFERENCES qc_model_suites(suite_sha256)
);
CREATE TABLE IF NOT EXISTS qc_model_reviews (
    generation INTEGER PRIMARY KEY CHECK(generation > 0),
    action TEXT NOT NULL CHECK(action IN ('promote','rollback')),
    previous_version TEXT, target_version TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL, receipt_sha256 TEXT NOT NULL,
    reviewer TEXT NOT NULL, approval_evidence_sha256 TEXT NOT NULL UNIQUE,
    review_sha256 TEXT NOT NULL UNIQUE, review_json TEXT NOT NULL,
    FOREIGN KEY(target_version) REFERENCES qc_model_artifacts(version),
    FOREIGN KEY(receipt_sha256) REFERENCES qc_model_evaluations(receipt_sha256)
);
CREATE TABLE IF NOT EXISTS qc_private_candidate (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    generation INTEGER NOT NULL CHECK(generation >= 0), version TEXT,
    artifact_sha256 TEXT, receipt_sha256 TEXT,
    FOREIGN KEY(version) REFERENCES qc_model_artifacts(version),
    FOREIGN KEY(receipt_sha256) REFERENCES qc_model_evaluations(receipt_sha256)
);
INSERT OR IGNORE INTO qc_private_candidate(singleton,generation) VALUES(1,0);
"""


class RegistryError(ValueError):
    """Invalid or conflicting model lifecycle operation."""


@dataclass(frozen=True)
class Candidate:
    generation: int
    version: str | None
    artifact_sha256: str | None
    receipt_sha256: str | None


def _digest(value: object, name: str) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise RegistryError(f"{name} must be a lowercase SHA-256 digest")
    return value


def _identifier(value: object, name: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise RegistryError(f"invalid {name}")
    return value


def _bounded_int(value: object, name: str, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= _MAX_COUNT:
        raise RegistryError(f"invalid {name}")
    return value


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False)


def _json_digest(value: object) -> str:
    return hashlib.sha256(_json(value).encode("ascii")).hexdigest()


def _bytes_digest(blob: bytes | BinaryIO) -> tuple[str, int]:
    """Hash bytes from a trusted caller, never a filename or URL."""
    sha = hashlib.sha256()
    size = 0

    def update(chunk: bytes) -> None:
        nonlocal size
        if type(chunk) is not bytes:
            raise RegistryError("artifact reader must return bytes")
        size += len(chunk)
        sha.update(chunk)

    if type(blob) is bytes:
        update(blob)
    elif hasattr(blob, "read"):
        # Caller supplies an open stream at the beginning of the artifact.
        while True:
            chunk = blob.read(_MAX_CHUNK)
            if type(chunk) is not bytes or len(chunk) > _MAX_CHUNK:
                raise RegistryError("invalid artifact stream chunk")
            if not chunk:
                break
            update(chunk)
    else:
        raise RegistryError("artifact must be bytes or an open binary stream")
    if size <= 0:
        raise RegistryError("empty artifact")
    return sha.hexdigest(), size


def _wilson_lower(correct: int, admitted: int) -> float:
    if not admitted:
        return 0.0
    z = 1.96
    p = correct / admitted
    return (p + z*z/(2*admitted) - z*math.sqrt(
        p*(1-p)/admitted + z*z/(4*admitted*admitted)
    )) / (1 + z*z/admitted)


class ArtifactRegistry:
    """SQLite contract for isolated QC artifacts; no production authority.

    Use a dedicated, trusted database connection with no active transaction.
    Immutable history is enforced by database triggers; this is not a substitute
    for OS protection against an administrator who can rewrite the database.
    """

    def __init__(self, connection: sqlite3.Connection):
        if not isinstance(connection, sqlite3.Connection):
            raise RegistryError("dedicated SQLite connection required")
        if connection.in_transaction:
            raise RegistryError("registry requires an idle connection")
        self._db = connection
        self._db.execute("PRAGMA foreign_keys=ON")
        # SQLite INSERT OR REPLACE runs DELETE triggers only with this enabled.
        self._db.execute("PRAGMA recursive_triggers=ON")
        self._db.executescript(_SCHEMA)
        # Table identifiers are constants, not request data.
        for table in ("qc_model_artifacts", "qc_model_suites",
                      "qc_model_evaluations", "qc_model_reviews"):
            for op in ("UPDATE", "DELETE"):
                trigger = f"{table}_immutable_{op.lower()}"
                self._db.execute(
                    f"CREATE TRIGGER IF NOT EXISTS {trigger} BEFORE {op} ON {table} "
                    "BEGIN SELECT RAISE(ABORT, 'immutable model lifecycle record'); END"
                )
        self._db.commit()

    @contextmanager
    def _transaction(self):
        if self._db.in_transaction:
            raise RegistryError("registry requires an idle connection")
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise

    def register_artifact(self, *, version: str, artifact: bytes | BinaryIO,
                          expected_sha256: str, trainer: str,
                          training_manifest_sha256: str,
                          source_model_sha256: str) -> dict:
        """Register exact observed bytes and provenance; no training is implied."""
        version = _identifier(version, "version")
        trainer = _identifier(trainer, "trainer")
        expected = _digest(expected_sha256, "artifact_sha256")
        training = _digest(training_manifest_sha256, "training_manifest_sha256")
        source = _digest(source_model_sha256, "source_model_sha256")
        actual, size = _bytes_digest(artifact)
        if actual != expected:
            raise RegistryError("artifact digest mismatch")
        descriptor = {"schema": "qc-artifact-v1", "version": version,
                      "artifact_sha256": actual, "artifact_bytes": size,
                      "trainer": trainer, "training_manifest_sha256": training,
                      "source_model_sha256": source}
        digest = _json_digest(descriptor)
        with self._transaction():
            row = self._db.execute(
                "SELECT descriptor_sha256 FROM qc_model_artifacts WHERE version=?",
                (version,),
            ).fetchone()
            if row is not None:
                if row[0] != digest:
                    raise RegistryError("version already binds different artifact/provenance")
            else:
                self._db.execute(
                    "INSERT INTO qc_model_artifacts VALUES(?,?,?,?,?,?,?,?)",
                    (version, actual, size, trainer, training, source,
                     _json(descriptor), digest),
                )
        return {**descriptor, "descriptor_sha256": digest}

    def register_suite(self, *, label: str, denominators: Mapping[str, int],
                       fit_manifest_sha256: str, calibration_manifest_sha256: str,
                       test_manifest_sha256: str,
                       retention_manifest_sha256: str,
                       admission_manifest_sha256: str,
                       neutral_manifest_sha256: str,
                       admission_pool_size: int, minimum_admitted: int = 40) -> str:
        """Freeze exact finite denominators and distinct source manifest bindings.

        Digests alone cannot prove disjoint sources; independent evaluator
        attestation and its evidence digest remain required.
        """
        label = _identifier(label, "benchmark label")
        if not isinstance(denominators, Mapping) or set(denominators) != _METRICS:
            raise RegistryError("finite suite must define all required metrics")
        counts = {k: _bounded_int(v, k, 1) for k, v in denominators.items()}
        if not (counts["answer_exact"] == counts["evidence_exact"] ==
                counts["joint_exact"]):
            raise RegistryError("answer, evidence and joint case counts must match")
        if counts["answer_exact"] < 80 or counts["retention_exact"] < 25 or counts["neutral_exact"] < 20:
            raise RegistryError("finite suite is below minimum test/retention/neutral counts")
        if counts["evidence_precision"] < counts["evidence_exact"] or counts["evidence_precision"] != counts["evidence_recall"]:
            raise RegistryError("100% fact precision and recall require equal nontrivial gold counts")
        manifests = {name: _digest(value, name) for name, value in {
            "fit": fit_manifest_sha256, "calibration": calibration_manifest_sha256,
            "test": test_manifest_sha256,
            "retention": retention_manifest_sha256, "admission": admission_manifest_sha256,
            "neutral": neutral_manifest_sha256,
        }.items()}
        if len(set(manifests.values())) != len(manifests):
            raise RegistryError("source manifest digests must be distinct")
        pool = _bounded_int(admission_pool_size, "admission pool", 40)
        minimum = _bounded_int(minimum_admitted, "minimum admitted", 40)
        if minimum > pool:
            raise RegistryError("minimum admitted exceeds admission pool")
        suite = {"schema": "qc-benchmark-suite-v1", "scope": _SCOPE,
                 "label": label, "denominators": counts, "manifests": manifests,
                 "admission_pool_size": pool, "minimum_admitted": minimum,
                 "admission_threshold": 0.90,
                 "minimum_wilson_lower": 0.90}
        digest = _json_digest(suite)
        with self._transaction():
            self._db.execute(
                "INSERT OR IGNORE INTO qc_model_suites VALUES(?,?)",
                (digest, _json(suite)),
            )
        return digest

    def _artifact(self, version: str) -> dict:
        row = self._db.execute(
            "SELECT descriptor_json,descriptor_sha256 FROM qc_model_artifacts WHERE version=?",
            (_identifier(version, "version"),),
        ).fetchone()
        if row is None:
            raise RegistryError("unknown artifact version")
        descriptor = json.loads(row[0])
        if _json_digest(descriptor) != row[1]:
            raise RegistryError("artifact descriptor integrity failure")
        return descriptor

    def _suite(self, digest: str) -> dict:
        row = self._db.execute(
            "SELECT suite_json FROM qc_model_suites WHERE suite_sha256=?",
            (_digest(digest, "suite digest"),),
        ).fetchone()
        if row is None:
            raise RegistryError("unknown benchmark suite")
        suite = json.loads(row[0])
        if _json_digest(suite) != digest:
            raise RegistryError("benchmark suite integrity failure")
        return suite

    def record_evaluation(self, *, version: str, artifact_sha256: str,
                          suite_sha256: str, evaluator: str,
                          evaluation_evidence_sha256: str,
                          source_disjointness_verified: bool,
                          counts: Mapping[str, tuple[int, int]],
                          admitted: int, admitted_correct: int, admission_threshold: float) -> str:
        """Immutable evaluation receipt; a failed evaluation is still recorded.

        Counts and source-disjointness are attested by independent evaluator.
        An authenticated integration must establish evaluator trust and verify
        the referenced evidence. This function computes gates, not truth.
        """
        evaluator = _identifier(evaluator, "evaluator")
        artifact = self._artifact(version)
        if evaluator == artifact["trainer"]:
            raise RegistryError("trainer cannot issue independent evaluation")
        if _digest(artifact_sha256, "artifact digest") != artifact["artifact_sha256"]:
            raise RegistryError("evaluation artifact mismatch")
        suite = self._suite(suite_sha256)
        if suite["manifests"]["fit"] != artifact["training_manifest_sha256"]:
            raise RegistryError("benchmark training manifest mismatch")
        evidence = _digest(evaluation_evidence_sha256, "evaluation evidence")
        if type(source_disjointness_verified) is not bool:
            raise RegistryError("source disjointness requires explicit boolean")
        if not isinstance(counts, Mapping) or set(counts) != _METRICS:
            raise RegistryError("evaluation must contain every metric")
        normalized = {}
        for name, pair in counts.items():
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise RegistryError("metric requires correct and total counts")
            correct = _bounded_int(pair[0], "correct")
            total = _bounded_int(pair[1], "total")
            if correct > total:
                raise RegistryError("correct count exceeds total")
            # Incorrect precision may yield a different number of predictions;
            # permit recording failure, not promotion using changed denominators.
            normalized[name] = [correct, total]
        if type(admission_threshold) is not float or admission_threshold != suite["admission_threshold"]:
            raise RegistryError("evaluation admission threshold differs from frozen suite")
        admitted = _bounded_int(admitted, "admitted")
        admitted_correct = _bounded_int(admitted_correct, "admitted correct")
        if admitted_correct > admitted or admitted > suite["admission_pool_size"]:
            raise RegistryError("invalid admission counts")
        receipt = {
            "schema": "qc-evaluation-receipt-v1", "scope": _SCOPE,
            "version": version, "artifact_sha256": artifact_sha256,
            "suite_sha256": suite_sha256, "evaluator": evaluator,
            "evaluation_evidence_sha256": evidence,
            "source_disjointness_verified": source_disjointness_verified,
            "counts": normalized, "admitted": admitted,
            "admitted_correct": admitted_correct, "admission_threshold": admission_threshold,
        }
        digest = _json_digest(receipt)
        with self._transaction():
            self._db.execute(
                "INSERT OR IGNORE INTO qc_model_evaluations VALUES(?,?,?,?,?)",
                (digest, version, suite_sha256, evaluator, _json(receipt)),
            )
        return digest

    def _receipt(self, digest: str) -> dict:
        row = self._db.execute(
            "SELECT receipt_json FROM qc_model_evaluations WHERE receipt_sha256=?",
            (_digest(digest, "receipt digest"),),
        ).fetchone()
        if row is None:
            raise RegistryError("unknown evaluation receipt")
        receipt = json.loads(row[0])
        if _json_digest(receipt) != digest:
            raise RegistryError("evaluation receipt integrity failure")
        return receipt

    def qualification(self, receipt_sha256: str) -> dict:
        """Compute finite qualification independently of approval or activation."""
        receipt = self._receipt(receipt_sha256)
        suite = self._suite(receipt["suite_sha256"])
        artifact = self._artifact(receipt["version"])
        gates = {
            name: receipt["counts"][name] == [total, total]
            for name, total in suite["denominators"].items()
        }
        lower = _wilson_lower(receipt["admitted_correct"], receipt["admitted"])
        gates.update({
            "source_disjointness_attested": receipt["source_disjointness_verified"],
            "artifact_binding": receipt["artifact_sha256"] == artifact["artifact_sha256"],
            "training_manifest_binding": suite["manifests"]["fit"] ==
                artifact["training_manifest_sha256"],
            "independent_evaluator": receipt["evaluator"] != artifact["trainer"],
            "confidence_admission": (
                receipt["admission_threshold"] == suite["admission_threshold"] and
                receipt["admitted"] >= suite["minimum_admitted"] and
                receipt["admitted_correct"] == receipt["admitted"] and
                lower >= suite["minimum_wilson_lower"]
            ),
        })
        return {"scope": _SCOPE, "receipt_sha256": receipt_sha256,
                "qualified": all(gates.values()), "gates": gates,
                "wilson_lower": lower, "production_authorized": False}

    def active_candidate(self) -> Candidate:
        row = self._db.execute(
            "SELECT generation,version,artifact_sha256,receipt_sha256 "
            "FROM qc_private_candidate WHERE singleton=1"
        ).fetchone()
        if row is None:
            raise RegistryError("private candidate pointer missing")
        selected = Candidate(*row)
        latest = self._db.execute(
            "SELECT generation,review_json,review_sha256 FROM qc_model_reviews ORDER BY generation DESC LIMIT 1"
        ).fetchone()
        if latest is None:
            if selected != Candidate(0, None, None, None):
                raise RegistryError("selected candidate lacks reviewed history")
        else:
            reviewed = json.loads(latest[1])
            if (latest[0] != selected.generation or _json_digest(reviewed) != latest[2] or
                    reviewed["generation"] != selected.generation or
                    reviewed["target_version"] != selected.version or
                    reviewed["artifact_sha256"] != selected.artifact_sha256 or
                    reviewed["receipt_sha256"] != selected.receipt_sha256):
                raise RegistryError("private candidate pointer does not match latest reviewed history")
        return selected

    def _review(self, *, action: str, version: str, artifact: bytes | BinaryIO,
                receipt_sha256: str, reviewer: str,
                approval_evidence_sha256: str, expected_generation: int) -> Candidate:
        """Commit review + pointer atomically, using caller-authenticated reviewer.

        Rehash actual artifact bytes in the request before selector activation.
        The caller must retain exact verified bytes for any later use.
        """
        reviewer = _identifier(reviewer, "reviewer")
        approval = _digest(approval_evidence_sha256, "approval evidence")
        generation = _bounded_int(expected_generation, "expected generation")
        receipt_sha256 = _digest(receipt_sha256, "evaluation receipt")
        version = _identifier(version, "version")
        actual, size = _bytes_digest(artifact)
        with self._transaction():
            before = self.active_candidate()
            if before.generation != generation:
                raise RegistryError("candidate changed; review requires current generation")
            if before.version == version:
                raise RegistryError("candidate already selected")
            descriptor = self._artifact(version)
            receipt = self._receipt(receipt_sha256)
            if receipt["version"] != version or actual != descriptor["artifact_sha256"] or size != descriptor["artifact_bytes"]:
                raise RegistryError("review target/bytes/receipt mismatch")
            if reviewer in (descriptor["trainer"], receipt["evaluator"]):
                raise RegistryError("reviewer must be distinct from trainer and evaluator")
            if not self.qualification(receipt_sha256)["qualified"]:
                raise RegistryError("finite benchmark not qualified")
            if approval == receipt["evaluation_evidence_sha256"]:
                raise RegistryError("review approval evidence must be independent of evaluation")
            if self._db.execute("SELECT 1 FROM qc_model_reviews WHERE approval_evidence_sha256=?", (approval,)).fetchone():
                raise RegistryError("review approval evidence was already used")
            if action == "rollback":
                if not before.version:
                    raise RegistryError("nothing selected to roll back")
                prior = self._db.execute(
                    "SELECT 1 FROM qc_model_reviews WHERE target_version=? "
                    "AND receipt_sha256=? AND generation<?",
                    (version, receipt_sha256, generation),
                ).fetchone()
                if not prior:
                    raise RegistryError("rollback target was not previously selected and reviewed")
            review = {
                "schema": "qc-model-review-v1", "scope": _SCOPE,
                "generation": generation+1, "action": action,
                "previous_version": before.version, "target_version": version,
                "artifact_sha256": actual, "receipt_sha256": receipt_sha256,
                "reviewer": reviewer, "approval_evidence_sha256": approval,
            }
            digest = _json_digest(review)
            self._db.execute(
                "INSERT INTO qc_model_reviews VALUES(?,?,?,?,?,?,?,?,?,?)",
                (generation+1, action, before.version, version, actual,
                 receipt_sha256, reviewer, approval, digest, _json(review)),
            )
            cur = self._db.execute(
                "UPDATE qc_private_candidate SET generation=?,version=?,"
                "artifact_sha256=?,receipt_sha256=? WHERE singleton=1 AND generation=?",
                (generation+1, version, actual, receipt_sha256, generation),
            )
            if cur.rowcount != 1:
                raise RegistryError("candidate CAS failed")
        return Candidate(generation+1, version, actual, receipt_sha256)

    def promote(self, *, version: str, artifact: bytes | BinaryIO,
                receipt_sha256: str, reviewer: str,
                approval_evidence_sha256: str, expected_generation: int) -> Candidate:
        """Explicit reviewed private selection only; never a production release."""
        return self._review(action="promote", version=version, artifact=artifact,
                            receipt_sha256=receipt_sha256, reviewer=reviewer,
                            approval_evidence_sha256=approval_evidence_sha256,
                            expected_generation=expected_generation)

    def rollback(self, *, version: str, artifact: bytes | BinaryIO,
                 receipt_sha256: str, reviewer: str,
                 approval_evidence_sha256: str, expected_generation: int) -> Candidate:
        """Explicitly select a previously reviewed, qualified candidate."""
        return self._review(action="rollback", version=version, artifact=artifact,
                            receipt_sha256=receipt_sha256, reviewer=reviewer,
                            approval_evidence_sha256=approval_evidence_sha256,
                            expected_generation=expected_generation)

    def verify_selected(self, artifact: bytes | BinaryIO) -> Candidate:
        """Read-only verification of selected artifact; does not load or execute."""
        selected = self.active_candidate()
        if not selected.version:
            raise RegistryError("no private candidate selected")
        descriptor = self._artifact(selected.version)
        actual, size = _bytes_digest(artifact)
        if actual != selected.artifact_sha256 or actual != descriptor["artifact_sha256"] or size != descriptor["artifact_bytes"]:
            raise RegistryError("selected artifact digest or size mismatch")
        if not selected.receipt_sha256 or not self.qualification(selected.receipt_sha256)["qualified"]:
            raise RegistryError("selected artifact qualification unavailable")
        receipt = self._receipt(selected.receipt_sha256)
        if receipt["version"] != selected.version:
            raise RegistryError("selected receipt version mismatch")
        # A concurrent promotion during the read cannot be reported as current.
        if self.active_candidate() != selected:
            raise RegistryError("private candidate changed during verification")
        return selected

    def history(self) -> tuple[dict, ...]:
        """Immutable review metadata, in generation order."""
        rows = self._db.execute(
            "SELECT review_json,review_sha256 FROM qc_model_reviews ORDER BY generation"
        ).fetchall()
        history = []
        for encoded, digest in rows:
            row = json.loads(encoded)
            if _json_digest(row) != digest:
                raise RegistryError("review integrity failure")
            history.append({**row, "review_sha256": digest})
        return tuple(history)
