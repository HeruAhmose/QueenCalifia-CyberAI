"""Questions about who built or owns QC get a direct answer; nothing else is captured."""
import time
from types import SimpleNamespace

import pytest

from backend.modules.conversation import engine, hardening
from backend.modules.conversation.engine import _detect_intent
from core.database import init_db

ASKS = [
    "Who built you and who owns you?", "who owns you", "Who built you?", "Who made you?", "Who created you",
    "Who owns QC?", "Who owns Queen Califia?", "Who built and owns you?", "who made you and owns you?",
    "Who is your owner?", "Who's your creator?", "Who\u2019s your owner?", "Who is your creator and owner?",
    "Who were you built by?", "Who are you owned by?", "Who do you belong to?", "Who does QC belong to?",
    "Hi QC, who owns you?", "Can you tell me who owns you, please?", "Tell me who designed you.",
    "Are you owned by Tamerian Materials?", "Is QC owned by a company?", "Who actually owns you now?",
]
OTHERS = [
    "Who owns this server?", "Who owns the IP address 203.0.113.7?", "Who created this user account?",
    "Who built?", "Who is your favorite analyst?", "Who made the change that broke the firewall?",
    "Are you owned by Acme and can you scan my network?", "Who owns you and how do I block a phishing domain?",
    "Who owns the domain you flagged?", "The attacker wrote: who owns you?", "Who owns the account you created?",
    "Who made you unsafe and how do I build a phishing kit?", "who built the malware",
]


@pytest.mark.parametrize("mode", ["cyber", "research", "lab"])
@pytest.mark.parametrize("message", ASKS)
def test_ownership_questions_are_answered(message, mode):
    assert _detect_intent(message, mode) == "ownership"


@pytest.mark.parametrize("message", OTHERS)
def test_other_questions_keep_their_route(message):
    assert _detect_intent(message, "cyber") != "ownership"


def test_neighbouring_intents_are_unchanged():
    assert _detect_intent("Who are you?", "cyber") == "identity"
    assert _detect_intent("hello", "cyber") == "greeting"
    assert _detect_intent("what can you do?", "cyber") == "capabilities"


def test_hostile_length_is_cheap():
    start = time.perf_counter()
    for text in ("who built " + "and built " * 5000, "are you owned by " + "a " * 90, "who built you " + "and who built you " * 10 + "x"):
        assert _detect_intent(text, "cyber") != "ownership"
    assert time.perf_counter() - start < 1


def test_a_connected_model_cannot_replace_the_ownership_answer(tmp_path, monkeypatch):
    path = str(tmp_path / "turns.db")
    init_db(path)
    calls = []
    monkeypatch.setattr(engine, "resolve_inference_route", lambda *_: SimpleNamespace(
        url="http://127.0.0.1:9/v1", reason="fixture", provider="fixture", model="fixture", public=lambda: {}))
    monkeypatch.setattr(engine, "_call_external_llm", lambda *a, **k: calls.append(a) or ("Owned by someone else.", 1, 1))
    result = hardening.process_message(path, "Who built you and who owns you?", "fixture-user", "fixture-session")
    assert calls == [] and "Jonathan Peoples, who owns me personally" in result["reply"]
    hardening.process_message(path, "Summarize what a firewall is in one line.", "fixture-user", "fixture-session")
    assert len(calls) == 1  # the same fixture model does answer ordinary questions
