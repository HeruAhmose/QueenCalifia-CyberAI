"""Isolated, fictional context privacy contract; never instantiates QC services."""
from __future__ import annotations
import importlib.util
import logging
import sys
from pathlib import Path

import pytest

# Load just the standard-library privacy module, not the operational package.
_spec = importlib.util.spec_from_file_location(
    "qc_context_privacy_only", Path(__file__).resolve().parents[1] / "sovereignty" / "prompt_guard.py"
)
_guard = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _guard
_spec.loader.exec_module(_guard)

MARKER = "FICTIONAL-CONFIDENTIAL-CONTEXT-MARKER"

@pytest.mark.parametrize("kind", ["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "])
@pytest.mark.parametrize("closed", [True, False])
def test_complete_fictional_envelope_is_redacted(kind, closed):
    prefix = f"Public preface\n-----BEGIN {kind}PRIVATE KEY-----\n"
    suffix = f"\n-----END {kind}PRIVATE KEY-----\nPublic footer" if closed else ""
    raw = prefix + MARKER + "\n" + MARKER + suffix
    result = _guard.sanitize_untrusted_text(raw)
    assert MARKER not in result
    assert "[REDACTED:SECRET]" in result
    assert result.startswith("Public preface")
    assert ("Public footer" in result) is closed
    assert _guard.scan_for_injection(raw).secrets_detected >= 1

def test_truncation_within_envelope_never_preserves_body_fragment():
    prefix = "Public\n-----BEGIN PRIVATE KEY-----\n"
    result = _guard.sanitize_untrusted_text(prefix + MARKER, max_len=len(prefix) + 9)
    assert MARKER[:9] not in result
    assert result.startswith("Public")

@pytest.mark.parametrize("project", [_guard.build_safe_context, _guard.sanitize_telemetry])
@pytest.mark.parametrize("label", [
    "password","API_KEY","Authorization","private-key","refresh token",
    "secretKey","access_token","client-secret","bearer","passwd","pwd",
])
def test_structured_field_value_is_never_emitted(project, label):
    data = {label: MARKER, "title": "Public example"}
    copy = data.copy()
    output = project(data)
    assert MARKER not in output[label]
    assert output["title"] == "Public example"
    assert data == copy

@pytest.mark.parametrize("project", [_guard.build_safe_context, _guard.sanitize_telemetry])
def test_nested_projection_preserves_benign_evidence_and_omits_private_values(project):
    nested = {"rows": [{"password": MARKER, "title": "Public row"}, {"metadata": [{"private_key": MARKER}]}],
              "flags": (True, False), "count": 2}
    raw = {"evidence": nested}
    before = repr(raw)
    out = project(raw)["evidence"]
    assert MARKER not in out
    assert "Public row" in out
    assert "True" in out and "False" in out and "'count': 2" in out
    assert repr(raw) == before

@pytest.mark.parametrize("project", [_guard.build_safe_context, _guard.sanitize_telemetry])
def test_unknown_objects_are_not_stringified_or_logged(project, caplog):
    class PrivateObject:
        def __str__(self):
            raise AssertionError(MARKER)
        def __repr__(self):
            raise AssertionError(MARKER)
    with caplog.at_level(logging.WARNING):
        out = project({"opaque": PrivateObject(), "rows": [PrivateObject()]})
    assert MARKER not in repr(out)
    assert MARKER not in caplog.text
    assert "[OMITTED:UNSUPPORTED_CONTEXT_TYPE]" in out["opaque"]
    assert "[OMITTED:UNSUPPORTED_CONTEXT_TYPE]" in out["rows"]

@pytest.mark.parametrize("project", [_guard.build_safe_context, _guard.sanitize_telemetry])
def test_cycle_is_bounded_without_mutating_source(project):
    cycle = []
    cycle.append(cycle)
    out = project({"rows": cycle})["rows"]
    assert "[OMITTED:CONTEXT_LIMIT]" in out
    assert cycle[0] is cycle

@pytest.mark.parametrize("project", [_guard.build_safe_context, _guard.sanitize_telemetry])
def test_projection_budget_and_output_caps(project):
    many = [{"title": f"Public row {i}"} for i in range(1000)]
    out = project({"row": many, "tail": "A" * 200}, max_field_len=128, max_total_len=160)
    assert sum(map(len, out.values())) <= 160
    assert "Public row 0" in out["row"]
    assert len(many) == 1000

def test_existing_literal_pattern_and_log_counts_remain_private(caplog):
    with caplog.at_level(logging.WARNING, logger="sovereignty.prompt_guard"):
        output = _guard.sanitize_untrusted_text(f"password={MARKER}", context_label=MARKER)
    assert MARKER not in output and MARKER not in caplog.text
    assert "redactions=1" in caplog.text

@pytest.mark.parametrize("project", [_guard.build_safe_context, _guard.sanitize_telemetry])
def test_benign_scalars_and_container_preserved(project):
    raw = {"title":"Public title", "false_value":False, "empty":None, "count":12,
           "password_policy": "Use approved guidance", "rows":[{"value":1}, "public"]}
    assert project(raw) == {"title":"Public title", "false_value":"False", "empty":"",
                           "count":"12", "password_policy":"Use approved guidance",
                           "rows":"[{'value': 1}, 'public']"}

def test_two_envelopes_preserve_intervening_public_text():
    raw = (f"-----BEGIN PRIVATE KEY-----\n{MARKER}\n-----END PRIVATE KEY-----\n"
           f"Public interval\n-----BEGIN RSA PRIVATE KEY-----\n{MARKER}\n"
           "-----END RSA PRIVATE KEY-----\nPublic footer")
    out = _guard.sanitize_untrusted_text(raw)
    assert MARKER not in out and out.count("[REDACTED:SECRET]") == 2
    assert "Public interval" in out and "Public footer" in out

@pytest.mark.parametrize("project", [_guard.build_safe_context, _guard.sanitize_telemetry])
def test_out_of_range_numeric_representation_does_not_raise(project):
    if not hasattr(sys, "get_int_max_str_digits") or sys.get_int_max_str_digits() == 0:
        pytest.skip("runtime has no configured integer representation limit")
    number = 10 ** (sys.get_int_max_str_digits() + 1)
    assert project({"row": [number]})["row"] == "[OMITTED:UNSUPPORTED_CONTEXT_VALUE]"
