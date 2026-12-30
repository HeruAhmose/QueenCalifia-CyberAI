"""Read-only active conversation-memory projection.

Conversation history is retained. Recall uses the newest journal assertion,
or the most recent legacy row for keys without a journal assertion; an expired or invalid latest assertion is unavailable rather
than silently reviving a superseded assertion.
"""
from __future__ import annotations

from datetime import datetime, timezone

from core.database import get_db

_PAGE_SIZE = 64
_MAX_RESULTS = 30

# Event IDs are distinct from legacy IDs; journal-backed keys necessarily
# follow the legacy cutover. Never revive a legacy row if its key is journaled.
_SELECT_LATEST = """
SELECT j.id, j.key, j.value, j.confidence, j.source, j.created_at, j.expires_at, 1 AS journal
FROM conversation_memory_assertions AS j
JOIN (
    SELECT MAX(id) AS latest_id
    FROM conversation_memory_assertions
    WHERE user_id=?
    GROUP BY key
) AS latest ON latest.latest_id=j.id
WHERE j.user_id=?
UNION ALL
SELECT m.id, m.key, m.value, m.confidence, m.source, m.created_at, m.expires_at, 0 AS journal
FROM memories AS m
JOIN (
    SELECT MAX(id) AS latest_id
    FROM memories
    WHERE user_id=?
    GROUP BY key
) AS latest ON latest.latest_id=m.id
WHERE m.user_id=? AND NOT EXISTS (
    SELECT 1 FROM conversation_memory_assertions AS j
    WHERE j.user_id=m.user_id AND j.key=m.key
)
ORDER BY journal DESC, id DESC
"""


def _is_active(expires_at: object, now: datetime) -> bool:
    if expires_at is None:
        return True
    if not isinstance(expires_at, str) or not expires_at.strip():
        return False
    try:
        expiry = datetime.fromisoformat(expires_at.strip())
        if expiry.utcoffset() is None:
            return False
        return expiry > now
    except (ValueError, OverflowError, TypeError):
        return False


def load_active_memories(
    db_path: str, user_id: str, limit: int = 10, *, now: datetime | None = None
) -> list[dict]:
    """Return up to 30 active, newest-per-key records for the supplied subject.

    A null expiry denotes no expiry. Non-null timestamps must be valid,
    timezone-aware ISO-8601 and strictly in the future. The bounded output
    is not an audit/history export; this function never modifies memory rows.
    """
    maximum = min(_MAX_RESULTS, max(0, limit))
    if not maximum:
        return []
    cutoff = now if now is not None else datetime.now(timezone.utc)
    if cutoff.utcoffset() is None:
        raise ValueError("Memory recall time must be timezone-aware")
    out = []
    with get_db(db_path) as connection:
        # One ordered query/snapshot; bounded fetch batches avoid materializing
        # or returning the historical rows while checking explicit expirations.
        cursor = connection.execute(
            _SELECT_LATEST, (user_id, user_id, user_id, user_id)
        )
        while len(out) < maximum:
            rows = cursor.fetchmany(_PAGE_SIZE)
            if not rows:
                break
            for row in rows:
                if not _is_active(row["expires_at"], cutoff):
                    continue
                out.append({
                    field: row[field]
                    for field in ("key", "value", "confidence", "source", "created_at")
                })
                if len(out) == maximum:
                    return out
            if len(rows) < _PAGE_SIZE:
                break
    return out
