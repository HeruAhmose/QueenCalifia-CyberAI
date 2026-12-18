"""Offline owner-attested correction quarantine; no runtime or model integration."""
from collections.abc import Mapping
import hashlib
import re
import sqlite3

TOKEN = re.compile(r"[a-zA-Z0-9_.:@-]{1,128}", re.ASCII)
MAX_CORRECTION_BYTES = 4096


def prepare(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS owner_correction_quarantine (
        owner TEXT NOT NULL, session TEXT NOT NULL, turn INTEGER NOT NULL,
        turn_digest TEXT NOT NULL, correction_digest TEXT NOT NULL, correction TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending' CHECK(status = 'pending'),
        PRIMARY KEY(owner, session, turn, turn_digest, correction_digest)
    )""")


def submit(*, sessions: sqlite3.Connection, quarantine: sqlite3.Connection,
           owner: str, verified_actor: str, owner_attestations: Mapping[tuple[str, str, int], str],
           session: str, turn: int, correction: str, enabled: bool = False) -> bool:
    """Stage explicitly provided text; return True for a new item, False for a replay.

    The trusted local caller must authenticate the actor and independently
    verify that the owner selected the exact session/assistant turn. The digest
    in the sealed attestation is over the exact UTF-8 assistant turn content.
    Legacy client-supplied user_id alone is never accepted as ownership proof.
    Use distinct dedicated SQLite connections; the sessions connection should
    be opened read-only. No network, training, approval, or activation is here.
    """
    if enabled is not True or not owner or verified_actor != owner:
        raise PermissionError("owner correction intake unavailable")
    if (not TOKEN.fullmatch(owner) or not isinstance(session, str)
            or not TOKEN.fullmatch(session) or type(turn) is not int
            or not 0 < turn <= 2**63 - 1 or type(correction) is not str
            or sessions is quarantine or len(correction) > MAX_CORRECTION_BYTES):
        raise ValueError("invalid correction input")
    note = correction.strip().encode("utf-8")
    if not note or len(note) > MAX_CORRECTION_BYTES or any(
            ch < 32 and ch not in (9, 10, 13) for ch in note):
        raise ValueError("invalid correction content")
    key = (owner, session, turn)
    digest = owner_attestations.get(key)
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise PermissionError("owner-attested assistant turn required")
    row = sessions.execute(
        "SELECT t.content FROM turns t JOIN sessions s ON s.id=t.session_id "
        "WHERE s.id=? AND s.user_id=? AND t.id=? AND t.role='assistant'",
        (session, owner, turn),
    ).fetchone()
    if (row is None or not isinstance(row[0], str)
            or hashlib.sha256(row[0].encode("utf-8")).hexdigest() != digest):
        raise PermissionError("owner-attested assistant turn required")
    with quarantine:
        result = quarantine.execute(
            "INSERT INTO owner_correction_quarantine "
            "(owner,session,turn,turn_digest,correction_digest,correction) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(owner,session,turn,turn_digest,correction_digest) DO NOTHING",
            (*key, digest, hashlib.sha256(note).hexdigest(), note.decode("utf-8")),
        )
    return result.rowcount == 1
