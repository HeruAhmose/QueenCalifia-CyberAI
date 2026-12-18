"""Offline, review-only staging for owner-curated educational text.

This library has no scheduler, filesystem reader, network client, model access,
or production integration. Callers supply bytes from their trusted local corpus.
An OS-protected manifest and separate human review are deployment prerequisites.
"""
from dataclasses import dataclass
from hashlib import sha256
import re
import sqlite3

MAX_BYTES = 65536
MAX_BATCH = 32
SUBJECTS = frozenset({"art", "history", "literature", "mathematics", "civics"})
ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
HASH = re.compile(r"[0-9a-f]{64}", re.ASCII)


@dataclass(frozen=True)
class Approval:
    source: str
    version: int
    subject: str
    digest: str


def prepare(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS curated_quarantine (
        source TEXT NOT NULL, version INTEGER NOT NULL, subject TEXT NOT NULL,
        digest TEXT NOT NULL, body TEXT NOT NULL, approved INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (source, version))""")
    db.execute("""CREATE TABLE IF NOT EXISTS curated_active (
        source TEXT PRIMARY KEY, version INTEGER NOT NULL)""")


def stage(db: sqlite3.Connection, manifest: tuple[Approval, ...],
          inputs: dict[tuple[str, int], bytes], *, enabled: bool = False) -> int:
    if enabled is not True:
        return 0
    if len(manifest) > MAX_BATCH or len(inputs) > MAX_BATCH:
        raise ValueError("batch limit")
    pending = {}
    for row in manifest:
        if (not ID.fullmatch(row.source) or type(row.version) is not int
                or not 1 <= row.version <= 2147483647 or row.subject not in SUBJECTS
                or not HASH.fullmatch(row.digest)):
            raise ValueError("invalid manifest entry")
        key = (row.source, row.version)
        if key in pending:
            raise ValueError("duplicate manifest entry")
        raw = inputs.get(key)
        if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES:
            raise ValueError("input missing or outside byte limit")
        if sha256(raw).hexdigest() != row.digest:
            raise ValueError("input digest does not match manifest")
        body = raw.decode("utf-8")
        if not body.strip() or any(ord(ch) < 32 and ch not in "\r\n\t" for ch in body):
            raise ValueError("input is not plain text")
        pending[key] = (row.subject, row.digest, body)
    if set(inputs) != set(pending):
        raise ValueError("inputs outside approved manifest")
    count = 0
    with db:
        for (source, version), values in pending.items():
            previous = db.execute(
                "SELECT subject,digest,body FROM curated_quarantine WHERE source=? AND version=?",
                (source, version)).fetchone()
            if previous is not None:
                if tuple(previous) != values:
                    raise ValueError("version is immutable")
                continue
            db.execute("INSERT INTO curated_quarantine VALUES (?,?,?,?,?,0)",
                       (source, version, *values))
            count += 1
    return count


def promote(db: sqlite3.Connection, approval: Approval, *,
            reviewer_confirmed: bool = False, evaluation_passed: bool = False,
            canary_passed: bool = False) -> None:
    # These are assertions from a trusted human-controlled caller, not auth or an evaluator.
    if not all(gate is True for gate in (reviewer_confirmed, evaluation_passed, canary_passed)):
        raise PermissionError("human review, evaluation and canary required")
    with db:
        result = db.execute(
            "UPDATE curated_quarantine SET approved=1 WHERE source=? AND version=? AND subject=? AND digest=?",
            (approval.source, approval.version, approval.subject, approval.digest))
        if result.rowcount != 1:
            raise ValueError("approval provenance mismatch")
        _activate(db, approval.source, approval.version)


def _activate(db: sqlite3.Connection, source: str, version: int) -> None:
    db.execute("INSERT INTO curated_active VALUES (?,?) "
               "ON CONFLICT(source) DO UPDATE SET version=excluded.version", (source, version))


def rollback(db: sqlite3.Connection, source: str, version: int, *,
             reviewer_confirmed: bool = False) -> None:
    if reviewer_confirmed is not True:
        raise PermissionError("human review required")
    with db:
        row = db.execute("SELECT 1 FROM curated_quarantine WHERE source=? AND version=? AND approved=1",
                         (source, version)).fetchone()
        if row is None:
            raise ValueError("rollback requires a previously approved version")
        _activate(db, source, version)


def active(db: sqlite3.Connection, source: str) -> tuple[int, str, str] | None:
    row = db.execute(
        "SELECT q.version,q.digest,q.body FROM curated_quarantine q JOIN curated_active a "
        "ON a.source=q.source AND a.version=q.version WHERE q.source=? AND q.approved=1",
        (source,)).fetchone()
    return tuple(row) if row else None
