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
        tokens = iter((token, token, token, token, "Explicit correction"))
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
