"""Dedicated offline owner/session adapter. Never attach to a runtime database."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3

from core.owner_corrections import TOKEN, _withdraw_pending, prepare, submit

SESSION_APP_ID = 0x51435053
QUARANTINE_APP_ID = 0x51435051
SECRET = re.compile(r"[A-Za-z0-9_-]{43,128}", re.ASCII)
DIGEST = re.compile(r"[a-f0-9]{64}", re.ASCII)


def _tag_empty_database(db: sqlite3.Connection, app_id: int) -> None:
    if db.execute("PRAGMA application_id").fetchone()[0] == app_id:
        return
    if (db.execute("PRAGMA application_id").fetchone()[0]
            or db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone()):
        raise ValueError("requires a dedicated empty or tagged lab database")
    db.execute(f"PRAGMA application_id={app_id}")


def _byte_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class PrivateOwnerLab:
    """Local service adapter for a single server-configured owner.

    Provision the plaintext with secrets.token_urlsafe(32) outside the lab,
    communicate it securely, and pass only the hexadecimal SHA-256 digest to
    this constructor. Transport, provisioning and OS access are out of scope.
    The databases and constructor are trusted and must not be user writable.
    Never expose record_assistant_turn as an owner/client-facing endpoint.
    """

    def __init__(self, sessions: sqlite3.Connection, quarantine: sqlite3.Connection, *,
                 owner: str, credential_digest: str | None = None, enabled: bool = False):
        self._enabled = enabled is True
        self._sessions = sessions
        self._quarantine = quarantine
        self._owner = owner
        self._credential_digest = credential_digest
        if not self._enabled:
            return
        if (type(owner) is not str or not TOKEN.fullmatch(owner)
                or type(credential_digest) is not str or not DIGEST.fullmatch(credential_digest)
                or sessions is quarantine):
            raise ValueError("invalid dedicated owner configuration")
        _tag_empty_database(sessions, SESSION_APP_ID)
        _tag_empty_database(quarantine, QUARANTINE_APP_ID)
        sessions.execute("PRAGMA foreign_keys=ON")
        with sessions:
            sessions.execute("CREATE TABLE IF NOT EXISTS owner_config "
                             "(slot INTEGER PRIMARY KEY CHECK(slot=1), principal TEXT NOT NULL)")
            sessions.execute("INSERT OR IGNORE INTO owner_config VALUES (1,?)", (owner,))
            if sessions.execute("SELECT principal FROM owner_config WHERE slot=1").fetchone()[0] != owner:
                raise ValueError("database is bound to another owner")
            sessions.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY,user_id TEXT NOT NULL)")
            sessions.execute("CREATE TABLE IF NOT EXISTS turns (id INTEGER PRIMARY KEY, "
                             "session_id TEXT NOT NULL REFERENCES sessions(id),role TEXT NOT NULL,content TEXT NOT NULL)")
            sessions.execute("CREATE TABLE IF NOT EXISTS owner_turn_attestations "
                             "(turn INTEGER PRIMARY KEY REFERENCES turns(id),digest TEXT NOT NULL)")
        with quarantine:
            quarantine.execute("CREATE TABLE IF NOT EXISTS owner_config "
                               "(slot INTEGER PRIMARY KEY CHECK(slot=1), principal TEXT NOT NULL)")
            quarantine.execute("INSERT OR IGNORE INTO owner_config VALUES (1,?)", (owner,))
            if quarantine.execute("SELECT principal FROM owner_config WHERE slot=1").fetchone()[0] != owner:
                raise ValueError("quarantine is bound to another owner")
            prepare(quarantine)

    @staticmethod
    def check_credential(*, owner: str, credential_digest: str | None, secret: str) -> None:
        if (type(owner) is not str or not TOKEN.fullmatch(owner)
                or type(credential_digest) is not str or not DIGEST.fullmatch(credential_digest)
                or type(secret) is not str or not SECRET.fullmatch(secret)
                or not hmac.compare_digest(_byte_digest(secret), credential_digest)):
            raise PermissionError("private owner authorization required")

    def _authenticate(self, secret: str) -> None:
        if not self._enabled:
            raise PermissionError("private owner authorization required")
        self.check_credential(owner=self._owner, credential_digest=self._credential_digest, secret=secret)

    def create_session(self, secret: str) -> str:
        self._authenticate(secret)
        session = "qc_" + secrets.token_urlsafe(24)
        with self._sessions:
            self._sessions.execute("INSERT INTO sessions VALUES (?,?)", (session, self._owner))
        return session

    def record_assistant_turn(self, session: str, content: str) -> int:
        """Trusted assistant writer only; attestation follows atomic session membership check."""
        if not self._enabled:
            raise PermissionError("private owner lab disabled")
        if (type(session) is not str or not TOKEN.fullmatch(session)
                or type(content) is not str or not content.strip()
                or len(content) > 65536 or len(content.encode("utf-8")) > 65536):
            raise ValueError("invalid assistant turn")
        with self._sessions:
            result = self._sessions.execute(
                "INSERT INTO turns (session_id,role,content) "
                "SELECT id,'assistant',? FROM sessions WHERE id=? AND user_id=?",
                (content, session, self._owner))
            if result.rowcount != 1:
                raise PermissionError("unknown owner session")
            turn = result.lastrowid
            self._sessions.execute("INSERT INTO owner_turn_attestations VALUES (?,?)",
                                   (turn, _byte_digest(content)))
        return turn

    def _verified_turn_digest(self, session: str, turn: int) -> str:
        if (type(session) is not str or not TOKEN.fullmatch(session) or type(turn) is not int
                or not 0 < turn <= 2**63 - 1):
            raise ValueError("invalid correction identity")
        row = self._sessions.execute(
            "SELECT a.digest,t.content,t.role FROM owner_turn_attestations a JOIN turns t ON t.id=a.turn "
            "JOIN sessions s ON s.id=t.session_id WHERE s.user_id=? AND s.id=? AND t.id=?",
            (self._owner, session, turn)).fetchone()
        if (row is None or row[2] != "assistant" or not isinstance(row[1], str)
                or not hmac.compare_digest(row[0], _byte_digest(row[1]))):
            raise PermissionError("owner-attested assistant turn required")
        return row[0]

    def submit_correction(self, secret: str, session: str, turn: int, correction: str) -> bool:
        self._authenticate(secret)
        digest = self._verified_turn_digest(session, turn)
        return submit(sessions=self._sessions, quarantine=self._quarantine,
                      owner=self._owner, verified_actor=self._owner, session=session, turn=turn,
                      owner_attestations={(self._owner, session, turn): digest},
                      correction=correction, enabled=True)


    def withdraw_turn_corrections(self, secret: str, session: str, turn: int) -> int:
        """Withdraw pending corrections for exactly one owner-attested turn."""
        self._authenticate(secret)
        digest = self._verified_turn_digest(session, turn)
        return _withdraw_pending(self._quarantine, owner=self._owner, session=session,
                                 turn=turn, turn_digest=digest)
