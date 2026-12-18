import hashlib
import secrets
import sqlite3

import pytest

from core.private_owner_lab import PrivateOwnerLab


@pytest.fixture
def config():
    session_db = sqlite3.connect(":memory:")
    quarantine = sqlite3.connect(":memory:")
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    yield session_db, quarantine, token, digest
    session_db.close()
    quarantine.close()


def test_disabled_is_inert_and_enabled_requires_digest(config):
    sessions, quarantine, token, _ = config
    with pytest.raises(PermissionError):
        PrivateOwnerLab(sessions, quarantine, owner="owner").create_session(token)
    assert not sessions.execute("SELECT name FROM sqlite_schema").fetchall()
    assert not quarantine.execute("SELECT name FROM sqlite_schema").fetchall()
    with pytest.raises(ValueError):
        PrivateOwnerLab(sessions, quarantine, owner="owner", enabled=True)


def test_no_admin_or_dev_bypass(config, monkeypatch):
    sessions, quarantine, _, digest = config
    monkeypatch.setenv("QC_NO_AUTH", "1")
    monkeypatch.setenv("QC_ADMIN_KEY", "generic-admin")
    lab = PrivateOwnerLab(sessions, quarantine, owner="owner", credential_digest=digest, enabled=True)
    for credential in ("generic-admin", secrets.token_urlsafe(32), "", digest):
        with pytest.raises(PermissionError):
            lab.create_session(credential)
    assert sessions.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0


def test_end_to_end_owner_session_assistant_turn_and_correction(config):
    sessions, quarantine, token, digest = config
    lab = PrivateOwnerLab(sessions, quarantine, owner="owner", credential_digest=digest, enabled=True)
    first, second = lab.create_session(token), lab.create_session(token)
    assert first != second
    assert sessions.execute("SELECT user_id FROM sessions WHERE id=?", (first,)).fetchone() == ("owner",)
    turn = lab.record_assistant_turn(first, "An educational statement.")
    assert lab.submit_correction(token, first, turn, "An explicit correction.")
    assert not lab.submit_correction(token, first, turn, "An explicit correction.")
    with pytest.raises(PermissionError):
        lab.submit_correction(token, second, turn, "Wrong session")
    with pytest.raises(PermissionError):
        lab.submit_correction(secrets.token_urlsafe(32), first, turn, "Wrong owner")
    with pytest.raises(PermissionError):
        lab.record_assistant_turn("unknown", "Unbound assistant output")
    assert quarantine.execute("SELECT owner,session,turn,status FROM owner_correction_quarantine").fetchall() == [
        ("owner", first, turn, "pending")]
    assert token not in "\n".join(sessions.iterdump())
    assert token not in "\n".join(quarantine.iterdump())


def test_refuse_legacy_storage_and_cross_owner_reopen(config):
    sessions, quarantine, _, digest = config
    sessions.execute("CREATE TABLE legacy_sessions (user_id TEXT)")
    with pytest.raises(ValueError):
        PrivateOwnerLab(sessions, quarantine, owner="owner", credential_digest=digest, enabled=True)
    with sqlite3.connect(":memory:") as fresh:
        PrivateOwnerLab(fresh, quarantine, owner="owner", credential_digest=digest, enabled=True)
        with pytest.raises(ValueError):
            PrivateOwnerLab(fresh, quarantine, owner="another", credential_digest=digest, enabled=True)


def test_refuse_modified_attested_turn(config):
    sessions, quarantine, token, digest = config
    lab = PrivateOwnerLab(sessions, quarantine, owner="owner", credential_digest=digest, enabled=True)
    session = lab.create_session(token)
    turn = lab.record_assistant_turn(session, "Original output.")
    sessions.execute("UPDATE turns SET content='Different' WHERE id=?", (turn,))
    with pytest.raises(PermissionError):
        lab.submit_correction(token, session, turn, "Correction")
    assert quarantine.execute("SELECT COUNT(*) FROM owner_correction_quarantine").fetchone()[0] == 0


def test_rejects_two_handles_to_same_backing_database(config):
    _, _, _, digest = config
    uri = "file:owner-lab-" + secrets.token_hex(8) + "?mode=memory&cache=shared"
    one, two = sqlite3.connect(uri, uri=True), sqlite3.connect(uri, uri=True)
    try:
        with pytest.raises(ValueError):
            PrivateOwnerLab(one, two, owner="owner", credential_digest=digest, enabled=True)
        assert not one.execute("SELECT name FROM sqlite_schema").fetchall()
    finally:
        one.close()
        two.close()


def test_reopen_with_rotated_credential(config):
    sessions, quarantine, token, digest = config
    initial = PrivateOwnerLab(sessions, quarantine, owner="owner", credential_digest=digest, enabled=True)
    session = initial.create_session(token)
    turn = initial.record_assistant_turn(session, "Initial assistant output.")
    replacement = secrets.token_urlsafe(32)
    rotated = PrivateOwnerLab(sessions, quarantine, owner="owner",
                              credential_digest=hashlib.sha256(replacement.encode()).hexdigest(), enabled=True)
    with pytest.raises(PermissionError):
        rotated.submit_correction(token, session, turn, "Old credential")
    assert rotated.submit_correction(replacement, session, turn, "New credential")


def test_owner_withdraws_only_selected_turn_without_resurrection(config):
    sessions, quarantine, token, digest = config
    lab = PrivateOwnerLab(sessions, quarantine, owner="owner", credential_digest=digest, enabled=True)
    session = lab.create_session(token)
    first = lab.record_assistant_turn(session, "First answer.")
    second = lab.record_assistant_turn(session, "Second answer.")
    removed = "Explicit test correction to withdraw."
    assert lab.submit_correction(token, session, first, removed)
    assert lab.submit_correction(token, session, second, "Unrelated turn correction.")
    with pytest.raises(PermissionError):
        lab.withdraw_turn_corrections(secrets.token_urlsafe(32), session, first)
    with pytest.raises(PermissionError):
        lab.withdraw_turn_corrections(token, lab.create_session(token), first)
    assert lab.withdraw_turn_corrections(token, session, first) == 1
    assert lab.withdraw_turn_corrections(token, session, first) == 0
    assert not lab.submit_correction(token, session, first, removed)
    assert quarantine.execute("SELECT turn,correction FROM owner_correction_quarantine").fetchall() == [
        (second, "Unrelated turn correction.")]
    (owner, sid, turn, td, cd, stamp) = quarantine.execute(
        "SELECT * FROM owner_correction_withdrawals").fetchone()
    assert (owner, sid, turn) == ("owner", session, first)
    assert td == hashlib.sha256(b"First answer.").hexdigest()
    assert cd == hashlib.sha256(removed.encode()).hexdigest()
    assert stamp.endswith("Z")
    assert removed not in "\n".join(quarantine.iterdump())
    assert sessions.execute("SELECT COUNT(*) FROM owner_turn_attestations").fetchone() == (2,)


def test_withdrawal_audit_and_removal_roll_back_together(config):
    sessions, quarantine, token, digest = config
    lab = PrivateOwnerLab(sessions, quarantine, owner="owner", credential_digest=digest, enabled=True)
    session = lab.create_session(token)
    turn = lab.record_assistant_turn(session, "Synthetic answer.")
    assert lab.submit_correction(token, session, turn, "Synthetic correction.")
    quarantine.execute("""
        CREATE TRIGGER synthetic_remove_failure BEFORE DELETE ON owner_correction_quarantine
        BEGIN SELECT RAISE(ABORT, 'synthetic remove failure'); END
    """)
    with pytest.raises(sqlite3.IntegrityError):
        lab.withdraw_turn_corrections(token, session, turn)
    assert quarantine.execute("SELECT COUNT(*) FROM owner_correction_withdrawals").fetchone() == (0,)
    assert quarantine.execute("SELECT COUNT(*) FROM owner_correction_quarantine").fetchone() == (1,)
