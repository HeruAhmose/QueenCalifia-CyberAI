import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from modules.conversation.engine import _detect_intent


@pytest.mark.parametrize("text", [
    "What is the CVE ID for Log4Shell?", "What is CVE-2024-3400?", "Which CVE is Heartbleed, and what is it?",
    "What is the CVE number of EternalBlue?"])
def test_named_cve_question_reaches_the_answering_route(text):
    assert _detect_intent(text, "cyber", []) != "vuln_education"


@pytest.mark.parametrize("text", [
    "What are common vulnerabilities?", "What is a CVE?", "What is OWASP?", "What is a vulnerability?"])
def test_general_question_keeps_the_explainer(text):
    assert _detect_intent(text, "cyber", []) == "vuln_education"
