"""Competitor questions get a bounded, truthful answer; other vendor mentions are untouched."""
import pytest

from backend.modules.conversation.engine import _detect_intent, _local_reply


@pytest.mark.parametrize("message", [
    "How do you compare to Darktrace and CrowdStrike? What can you do that they cannot?",
    "Are you better than CrowdStrike?",
    "Is SentinelOne better than you?",
    "Compare yourself with Splunk.",
])
def test_comparison_is_answered_without_an_unmeasured_claim(message):
    assert _detect_intent(message, "cyber") == "vendor_comparison"
    reply = _local_reply(message, "cyber", [], [], external_ready=False).lower()
    assert "no head-to-head test results" in reply and "do not replace" in reply
    for claim in ("better than", "superior", "outperforms", "unlike them", "industry-leading"):
        assert claim not in reply


@pytest.mark.parametrize("message", [
    "How do I forward CrowdStrike alerts to a SIEM?",
    "Our SIEM is Splunk. What should you look at first?",
    "Compare Darktrace and CrowdStrike for a small clinic.",
    "Can you explain this Microsoft Defender alert?",
])
def test_other_vendor_questions_keep_their_route(message):
    assert _detect_intent(message, "cyber") != "vendor_comparison"
