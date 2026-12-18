import hashlib
import sqlite3

from core.owner_corrections import prepare, submit

import pytest


@pytest.fixture
def intake():
    sessions = sqlite3.connect(":memory:")
    quarantine = sqlite3.connect(":memory:")
    sessions.executescript("""
    CREATE TABLE sessions (id TEXT PRIMARY KEY, user_id TEXT);
    CREATE TABLE turns (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content TEXT);
    INSERT INTO sessions VALUES ('mine','owner'), ('theirs','another'), ('unattested','owner');
    INSERT INTO turns VALUES (1,'mine','assistant','verified'),
      (2,'theirs','assistant','verified'), (3,'mine','user','verified'),
      (4,'unattested','assistant','verified');
    PRAGMA query_only=ON;
    """)
    prepare(quarantine)
    digest = hashlib.sha256(b"verified").hexdigest()
    yield dict(sessions=sessions, quarantine=quarantine, owner="owner", verified_actor="owner",
               owner_attestations={("owner", "mine", 1): digest}, session="mine", turn=1,
               correction="A source-backed clarification.")
    sessions.close()
    quarantine.close()


@pytest.mark.parametrize("changes", [{}, {"enabled": True, "verified_actor": "other"}])
def test_closed_without_trusted_owner_opt_in(intake, changes):
    with pytest.raises(PermissionError):
        submit(**(intake | changes))


def test_pending_idempotent_records_only_explicit_correction(intake):
    assert submit(**intake, enabled=True)
    assert not submit(**intake, enabled=True)
    assert intake["quarantine"].execute(
        "SELECT owner,session,turn,correction,status FROM owner_correction_quarantine"
    ).fetchall() == [("owner", "mine", 1, intake["correction"], "pending")]
    assert intake["sessions"].execute("SELECT content FROM turns WHERE id=1").fetchone() == ("verified",)


@pytest.mark.parametrize("session,turn,attest", [
    ("theirs", 2, True), ("mine", 3, True), ("unattested", 4, False),
    ("mine", 2, True), ("mine", 1, False),
])
def test_rejects_other_unreviewed_or_mismatched_turns(intake, session, turn, attest):
    digest = hashlib.sha256(b"verified" if turn != 1 else b"not the turn").hexdigest()
    attestations = {("owner", session, turn): digest} if attest or turn == 1 else {}
    with pytest.raises(PermissionError):
        submit(**(intake | dict(session=session, turn=turn, owner_attestations=attestations)), enabled=True)


@pytest.mark.parametrize("correction", [" ", "with\x00null", "a"*4097, "é"*2049])
def test_bounds(intake, correction):
    with pytest.raises(ValueError):
        submit(**(intake | dict(correction=correction)), enabled=True)
