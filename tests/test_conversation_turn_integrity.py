"""Requests must replace their own committed assistant turn, never the newest one."""
from types import SimpleNamespace

from backend.modules.conversation import engine, hardening
from core.database import get_db, init_db


def _rows(path, session):
    with get_db(path) as db:
        return [(r["role"], r["content"]) for r in db.execute(
            "SELECT role,content FROM turns WHERE session_id=? ORDER BY id",
            (session,),
        ).fetchall()]


def _insert(path, session, role, content):
    with get_db(path) as db:
        return db.execute(
            "INSERT INTO turns(session_id,role,content,created_at) VALUES(?,?,?,?) RETURNING id",
            (session, role, content, engine.utc_now()),
        ).fetchone()["id"]


def _fixture(tmp_path, monkeypatch):
    path = str(tmp_path / "turns.db")
    init_db(path)
    # Real engine/storage/override paths; no external inference or network.
    monkeypatch.setattr(engine, "resolve_inference_route", lambda *_: SimpleNamespace(
        url=None, reason="test-local", public=lambda: {}))
    monkeypatch.setattr(engine, "_local_reply", lambda *_a, **_kw: "A initial")
    engine.process_message(path, "Our environment has amber markers.", "fixture-user",
                           "fixture-session", force_local=True)
    return path


def test_late_context_correction_does_not_overwrite_newer_turn(tmp_path, monkeypatch):
    path = _fixture(tmp_path, monkeypatch)

    def interleave(db_path, event, user, session, details):
        # The engine has committed A; B is committed before A's override.
        assert event == "chat"
        _insert(db_path, session, "assistant", "B completed")

    monkeypatch.setattr(engine, "audit", interleave)
    result = hardening.process_message(path, "Summarize the environment facts",
                                       "fixture-user", "fixture-session")
    assistant = [text for role, text in _rows(path, "fixture-session") if role == "assistant"]
    assert result["engine"] == "local:context-continuity"
    assert assistant == ["A initial", result["reply"], "B completed"]
    assert "assistant_turn_ids" not in result and "turn_id" not in result


def test_guard_without_committed_turn_leaves_prior_history_intact(tmp_path, monkeypatch):
    path = _fixture(tmp_path, monkeypatch)
    before = _rows(path, "fixture-session")
    monkeypatch.setattr(engine, "process_message",
                        lambda *_a, **_kw: {"reply": "no row", "engine": "safety", "memories_added": []})
    result = hardening._guarded_result(path, "fixture-user", "fixture-session", "cyber", "guarded")
    assert result["reply"] == "guarded"
    assert _rows(path, "fixture-session") == before


def test_exact_row_correction_requires_same_session_and_assistant_role(tmp_path, monkeypatch):
    path = _fixture(tmp_path, monkeypatch)
    engine.process_message(path, "Other fixture", "fixture-user", "other-session", force_local=True)
    other = _insert(path, "other-session", "assistant", "other preserved")
    user = _insert(path, "fixture-session", "user", "user preserved")
    assistant = _insert(path, "fixture-session", "assistant", "correctable")
    hardening._replace_assistant_turn(path, "fixture-session", "fixture-user", other, "incorrect")
    hardening._replace_assistant_turn(path, "fixture-session", "fixture-user", user, "incorrect")
    hardening._replace_assistant_turn(path, "fixture-session", "fixture-user", assistant, "corrected")
    assert _rows(path, "other-session")[-1] == ("assistant", "other preserved")
    assert _rows(path, "fixture-session")[-2:] == [("user", "user preserved"), ("assistant", "corrected")]
