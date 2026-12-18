import hashlib
from pathlib import Path
import secrets
import sqlite3

import pytest

from core.curated_learning import Approval, active, promote, stage
from core.private_owner_lab import PrivateOwnerLab
from core import private_qc_bridge as bridge


def test_disabled_does_not_read_or_create(monkeypatch, capsys):
    def refuse(*args, **kwargs):
        pytest.fail("disabled must do nothing")
    monkeypatch.setattr(bridge.public_cli, "_dir", refuse)
    assert bridge.main([]) == 0
    assert "DISABLED" in capsys.readouterr().out


def test_cli_connected_private_correction_and_public_approval_boundary(monkeypatch, capsys):
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    monkeypatch.setenv("QC_LAB_OWNER", "owner")
    monkeypatch.setenv("QC_LAB_OWNER_SHA256", digest)
    monkeypatch.setattr(bridge.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(bridge.public_cli, "_dir", lambda value: Path(value))
    monkeypatch.setattr(bridge.public_cli, "_regular", lambda value: None)
    connect = sqlite3.connect
    prefix = "file:qc-bridge-" + secrets.token_hex(8)
    bind = {name: connect(prefix + name + "?mode=memory&cache=shared", uri=True)
            for name in ("owner", "correction", "public")}
    try:
        public = bind["public"]
        public.execute(f"PRAGMA application_id={bridge.public_cli.APP_ID}")
        from core.curated_learning import prepare
        prepare(public)
        body = b"Isolated educational fixture."
        row = Approval("art-note", 1, "art", hashlib.sha256(body).hexdigest())
        stage(public, (row,), {("art-note", 1): body}, enabled=True)
        assert active(public, "art-note") is None
        monkeypatch.setattr(bridge, "_private_database", lambda root, name:
                            connect(prefix + ("correction" if "corrections" in name else "owner")
                                    + "?mode=memory&cache=shared", uri=True))
        monkeypatch.setattr(bridge.sqlite3, "connect",
                            lambda *_args, **_kwargs: connect(prefix + "public?mode=memory&cache=shared", uri=True))
        tokens = iter((token, token, token, token, "Explicit correction", token))
        monkeypatch.setattr(bridge.getpass, "getpass", lambda prompt: next(tokens))
        flags = ["--enable", "--private-dir", "/private", "--public-dir", "/public"]
        assert bridge.main(flags + ["new"]) == 0
        session = capsys.readouterr().out.strip().split("=", 1)[1]
        assert bridge.main(flags + ["lookup", session, "art-note"]) == 0
        assert "No approved public note" in capsys.readouterr().out
        with pytest.raises(PermissionError):
            promote(public, row, reviewer_confirmed=True, evaluation_passed=True)
        promote(public, row, reviewer_confirmed=True, evaluation_passed=True, canary_passed=True)
        assert bridge.main(flags + ["lookup", session, "art-note"]) == 0
        report = capsys.readouterr().out
        assert "Isolated educational fixture." in report
        turn = report.splitlines()[0].split("=")[1]
        assert bridge.main(flags + ["correct", session, turn]) == 0
        assert "CORRECTION=QUARANTINED" in capsys.readouterr().out
        assert bind["correction"].execute("SELECT correction,status FROM owner_correction_quarantine").fetchall() == [
            ("Explicit correction", "pending")]
        assert bind["owner"].execute("SELECT COUNT(*) FROM owner_turn_attestations").fetchone() == (2,)
        assert bridge.main(flags + ["withdraw-corrections", session, turn]) == 0
        assert "CORRECTIONS_WITHDRAWN=1" in capsys.readouterr().out
        assert bind["correction"].execute("SELECT COUNT(*) FROM owner_correction_quarantine").fetchone() == (0,)
        assert bind["correction"].execute("SELECT COUNT(*) FROM owner_correction_withdrawals").fetchone() == (1,)
    finally:
        for db in bind.values():
            db.close()


def test_invalid_credential_refuses_before_initializing_private_stores(monkeypatch, capsys):
    monkeypatch.setenv("QC_LAB_OWNER", "owner")
    monkeypatch.setenv("QC_LAB_OWNER_SHA256", hashlib.sha256(secrets.token_bytes(32)).hexdigest())
    monkeypatch.setattr(bridge.public_cli, "_dir", lambda value: Path(value))
    monkeypatch.setattr(bridge.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(bridge.getpass, "getpass", lambda prompt: secrets.token_urlsafe(32))
    monkeypatch.setattr(bridge, "_private_database", lambda *_: pytest.fail("initialized without auth"))
    assert bridge.main(["--enable", "--private-dir", "/private", "--public-dir", "/public", "new"]) == 1
    assert "REFUSED" in capsys.readouterr().err


@pytest.mark.parametrize("mismatch", [True, False], ids=["mismatch-denied", "bounded-labeled-utf8"])
def test_approved_note_integrity_before_attestation(monkeypatch, capsys, mismatch):
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv("QC_LAB_OWNER", "owner")
    monkeypatch.setenv("QC_LAB_OWNER_SHA256", hashlib.sha256(token.encode()).hexdigest())
    monkeypatch.setattr(bridge.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(bridge.getpass, "getpass", lambda prompt: token)
    monkeypatch.setattr(bridge.public_cli, "_dir", lambda value: Path(value))
    monkeypatch.setattr(bridge.public_cli, "_regular", lambda value: None)
    connect = sqlite3.connect
    prefix = "file:qc-provenance-" + secrets.token_hex(8)
    monkeypatch.setattr(secrets, "token_urlsafe", lambda size: "-token-leading-dash")
    names = ("owner", "correction", "public")

    def store(name):
        return connect(prefix + name + "?mode=memory&cache=shared", uri=True)

    open_stores = {name: store(name) for name in names}
    try:
        from core.curated_learning import prepare
        public = open_stores["public"]
        public.execute(f"PRAGMA application_id={bridge.public_cli.APP_ID}")
        prepare(public)
        note = ("a" * 63999 + "éZ").encode("utf-8")
        digest = hashlib.sha256(note).hexdigest()
        approval = Approval("art-note", 1, "art", digest)
        stage(public, (approval,), {("art-note", 1): note}, enabled=True)
        # Synthetic-only reviewer/evaluator/canary fixture; not real-note approval.
        promote(public, approval, reviewer_confirmed=True, evaluation_passed=True, canary_passed=True)
        if mismatch:
            with public:
                public.execute("UPDATE curated_quarantine SET body=? WHERE source=?",
                               ("unexpected storage contents", approval.source))
        monkeypatch.setattr(bridge, "_private_database", lambda root, name:
                            store("correction" if "corrections" in name else "owner"))
        monkeypatch.setattr(bridge.sqlite3, "connect", lambda *_args, **_kwargs: store("public"))
        flags = ["--enable", "--private-dir", "/private", "--public-dir", "/public"]
        assert bridge.main(flags + ["new"]) == 0
        session = capsys.readouterr().out.strip().split("=", 1)[1]
        assert session == "qc_-token-leading-dash"
        result = bridge.main(flags + ["lookup", session, "art-note"])
        output = capsys.readouterr()
        state = open_stores["owner"]
        if mismatch:
            assert result == 1 and "REFUSED" in output.err and not output.out
            assert state.execute("SELECT COUNT(*) FROM turns").fetchone() == (0,)
            assert state.execute("SELECT COUNT(*) FROM owner_turn_attestations").fetchone() == (0,)
        else:
            assert result == 0 and "TURN=" in output.out
            (rendered,) = state.execute("SELECT content FROM turns").fetchone()
            header, excerpt = rendered.split("\n\n", 1)
            assert "excerpt (truncated)" in header
            assert f"SHA-256 (full source) {digest}" in header
            assert excerpt == "a" * 63999
            (turn_digest,) = state.execute("SELECT digest FROM owner_turn_attestations").fetchone()
            assert turn_digest == hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    finally:
        for db in open_stores.values():
            db.close()
