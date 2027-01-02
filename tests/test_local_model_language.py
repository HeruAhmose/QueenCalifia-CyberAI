"""A small local model that drifts into another language is asked once more."""
import pytest

from backend.modules.conversation import engine

LOCAL = engine.InferenceRoute("auto", None, "lm_studio", "m", "openai", "http://127.0.0.1:1234/v1/chat/completions")
DRIFT = "A firewall monitors traffic\u8fdb\u51fa\u7f51\u7edc"


@pytest.fixture
def model(monkeypatch):
    calls, answers = [], []

    def reply(system, messages, route, temperature=None):
        calls.append((system, temperature))
        return answers.pop(0), 1, 2

    monkeypatch.setattr(engine, "_request_llm", reply)
    return calls, answers


def ask(text, route=LOCAL):
    return engine._call_external_llm("persona", [{"role": "user", "content": text}], route)


def test_a_good_answer_is_used_as_is(model):
    calls, answers = model
    answers += ["A firewall filters traffic \u2014 that\u2019s \u201call\u201d. \u20ac5 \u2192 ok"]
    assert ask("What is a firewall?")[0].startswith("A firewall filters")
    assert len(calls) == 1 and "language of the user's latest message" in calls[0][0]


def test_a_drifting_answer_is_asked_for_again_and_both_are_counted(model):
    calls, answers = model
    answers += [DRIFT, "A firewall filters traffic."]
    assert ask("What is a firewall?") == ("A firewall filters traffic.", 2, 4)
    assert [t for _, t in calls] == [0.3, 0]


def test_a_requested_translation_or_a_failed_second_try_is_kept(model):
    _, answers = model
    answers += ["\u4f60\u597d", "\u4f60\u597d", DRIFT, ""]
    assert ask("Say hello in Chinese")[0] == "\u4f60\u597d"
    assert ask("What is a firewall?")[0] == DRIFT


def test_a_user_writing_in_that_script_is_answered_at_once(model):
    calls, answers = model
    answers += ["\u9632\u706b\u5899"]
    ask("\u4ec0\u4e48\u662f\u9632\u706b\u5899")
    assert len(calls) == 1


def test_hosted_models_are_unchanged(model):
    calls, answers = model
    answers += [DRIFT]
    hosted = engine.InferenceRoute("auto", None, "openai", "m", "openai", "https://api.openai.com/v1/chat/completions")
    assert ask("What is a firewall?", hosted)[0] == DRIFT
    assert calls == [("persona", None)]
