"""Transactional binding between conversation session IDs and their claimed subject.

This does not authenticate user_id. The current API uses a shared authorization
boundary; an independent principal mapping remains a separate requirement.
"""
from __future__ import annotations

from core.database import get_db, utc_now


class SessionOwnershipError(Exception):
    """An existing session is not bound to the requested subject."""


def bind_session(db_path, user_id: str, session_id: str, mode: str) -> None:
    """First writer atomically claims the session; owner never changes here."""
    now = utc_now()
    with get_db(db_path) as connection:
        # The canonical abstraction makes this an immediate SQLite write lock
        # or the existing PostgreSQL transaction advisory lock. The unique
        # session ID then guarantees a single first claimant.
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "INSERT OR IGNORE INTO sessions (id,user_id,mode,created_at,updated_at) VALUES (?,?,?,?,?)",
            (session_id, user_id, mode, now, now),
        )
        row = connection.execute("SELECT user_id FROM sessions WHERE id=?", (session_id,)).fetchone()
        if row is None or row["user_id"] != user_id:
            # An exception rolls back the transaction, without touching the
            # existing owner or logging caller-provided data in a denied turn.
            raise SessionOwnershipError("session is not available for this subject")
        changed = connection.execute(
            "UPDATE sessions SET updated_at=? WHERE id=? AND user_id=?",
            (now, session_id, user_id),
        )
        if changed.rowcount != 1:
            raise SessionOwnershipError("session is not available for this subject")
