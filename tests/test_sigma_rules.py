"""SigmaHQ rules: evaluator semantics, real recorded attacks, and one sample per rule."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from core.tamerian_mesh import TamerianSecurityMesh
from engines.log_intake import LogIntake, _sigma
from engines.sigma_rules import BUNDLE_PATH, Record, SigmaError, SigmaRuleSet, compile_detection, load_rules, source_key
from scripts.build_sigma_bundle import COVERAGE_PATH, coverage_page
from sigma_samples import samples

NOW = datetime.now(timezone.utc)
BUNDLE = json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))
RECORDED = json.loads((Path(__file__).parent / "fixtures/sigma/recorded_attacks.json").read_text(encoding="utf-8"))


def matched(log_format, record):
    result = _sigma(log_format, record, NOW)
    return {f["signature_id"].removeprefix("sigma:") for f in result[1]} if result else set()


def check(selection, data, condition="s", known=None):
    return compile_detection({"s": selection, "condition": condition})(Record(data, known))


@pytest.mark.parametrize("selection,value,expected", [
    ({"F": "AbC"}, "aBc", True), ({"F": "abc"}, "abcd", False), ({"F": "a*d"}, "abcd", True), ({"F": "a?c"}, "ac", False),
    ({"F": r"a\*c"}, "abc", False), ({"F": r"a\*c"}, "a*c", True), ({"F|contains": r"\\srv"}, r"x\srv", True),
    ({"F|endswith": r"\cmd.exe"}, r"C:\cmd.exe", True), ({"F|endswith": r"\cmd.exe"}, r"C:\cmd.exe.txt", False),
    ({"F|startswith": "C:"}, r"D:\C:", False), ({"F|contains|all": ["a", "b"]}, "a", False), ({"F|contains": ["a", "b"]}, "b", True),
    ({"F|contains|windash": " -enc "}, "x /enc y", True), ({"F|contains": " -enc "}, "x /enc y", False),
    ({"F|re": "^A+$"}, "aaa", False), ({"F|re|i": "^A+$"}, "aaa", True),
    ({"F|cidr": "10.0.0.0/8"}, "10.9.9.9", True), ({"F|cidr": "10.0.0.0/8"}, "11.0.0.1", False),
    ({"F|cidr": "10.0.0.0/8"}, "host", False), ({"F": None}, "", True), ({"F": None}, "x", False), ({"F": 5}, 5, True),
    ({"F|base64offset|contains": "secret"}, "eHNlY3JldHg=", True), (["word"], "a WORD b", True),
    ([{"F": "x"}, {"F": "y"}], "y", True), ({"F": "true"}, True, True),
])
def test_value_semantics(selection, value, expected):
    assert check(selection, {"F": value}) is expected


def test_nested_and_list_fields():
    assert check({"a.b": "x"}, {"a": {"b": "X"}}) is True
    assert check({"a.b": "y"}, {"a": [{"b": "x"}, {"b": "y"}]}) is True
    assert check({"F|fieldref": "G"}, {"F": "one", "G": "ONE"}) is True


@pytest.mark.parametrize("condition,data,expected", [
    ("a and not b", "a", True), ("a and not b", "ab", False), ("a or b and c", "a", True), ("(a or b) and c", "a", False),
    ("1 of x*", "", False), ("all of them", "abc", True), ("all of them", "ab", False), ("not 1 of a*", "b", True),
])
def test_condition_grammar(condition, data, expected):
    names = {n: {"F|contains": n} for n in "abc"}
    if "x*" in condition:
        names = {"x1": {"F": "1"}, "x2": {"F": "2"}}
    assert compile_detection({**names, "condition": condition})(Record({"F": data})) is expected


def test_a_field_the_source_cannot_carry_never_raises_an_alert():
    detection = {"s": {"Image": "a"}, "f": {"Hashes": "trusted"}, "condition": "s and not f"}
    assert compile_detection(detection)(Record({"Image": "a"})) is True
    assert compile_detection(detection)(Record({"Image": "a"}, frozenset({"Image"}))) is None


def test_windows_4688_fires_only_when_every_exception_can_be_checked():
    def rule(rule_id, excluded_field):
        return {"id": rule_id, "title": rule_id, "level": "high", "author": "a", "url": "u", "tactics": [], "techniques": [],
                "logsource": {"product": "windows", "category": "process_creation"},
                "detection": {"s": {"Image|endswith": r"\tool.exe"}, "f": {excluded_field: "trusted"}, "condition": "s and not f"}}
    rules = SigmaRuleSet([rule("checkable", "CommandLine"), rule("uncheckable", "Hashes")])
    old = rules.match_windows("Security", 4688, {"NewProcessName": r"C:\tool.exe", "CommandLine": "x"})
    sysmon = rules.match_windows("Microsoft-Windows-Sysmon/Operational", 1, {"Image": r"C:\tool.exe", "CommandLine": "x"})
    assert [r.rule_id for r in old] == ["checkable"]
    assert [r.rule_id for r in sysmon] == ["checkable", "uncheckable"]


@pytest.mark.parametrize("detection", [
    {"s": {"F|gt": 5}, "condition": "s"}, {"s": {"F": "a"}, "condition": "s | count() > 5"}, {"s": {"F": "a"}, "condition": "t"},
    {"s": {"F": "a"}, "condition": "(s"}, {"s": {"F|re": "("}, "condition": "s"}, {"s": {}, "condition": "s"},
])
def test_unsupported_logic_is_refused_not_guessed(detection):
    with pytest.raises(SigmaError):
        compile_detection(detection)


def test_unavailable_log_source_is_refused():
    with pytest.raises(SigmaError):
        source_key({"product": "macos", "category": "process_creation"})


def test_every_bundled_rule_is_attributed_mapped_and_fires_on_a_sample():
    rules = BUNDLE["rules"]
    assert load_rules().count == len(rules) >= 1000
    assert len({r["id"] for r in rules}) == len(rules)
    assert [r["id"] for r in rules if not (r["author"] and r["techniques"] and r["url"].startswith("https://github.com/SigmaHQ/"))] == []
    silent = [r["title"] for r in rules if not any(r["id"] in matched(*sample) for sample in samples(r))]
    assert silent == []


@pytest.mark.parametrize("case", RECORDED, ids=[c["rule_id"] for c in RECORDED])
def test_recorded_attack_is_detected(case):
    assert case["rule_id"] in set().union(*(matched("windows", record) for record in case["records"]))


def test_no_rule_stalls_on_hostile_input():
    slow = []
    for text in ("a" * 32768, "$e" * 16384, " -" * 16384, "A1+/" * 8192, "http://a." * 3600, "%a%" * 10000):
        class Hostile(Record):
            everything = [text.lower()]

            def get(self, name, text=text):
                return [text], [text.lower()]
        for rules in load_rules()._index.values():
            for rule in rules:
                start = time.perf_counter()
                rule.matches(Hostile({}))
                if time.perf_counter() - start > 1:
                    slow.append(rule.title)
    assert slow == []


def test_damaged_bundle_is_reported_not_hidden(tmp_path):
    bad = tmp_path / "rules.json"
    bad.write_text(json.dumps({**BUNDLE, "rules": BUNDLE["rules"][:5]}), encoding="utf-8")
    for path in (bad, tmp_path / "missing.json"):
        broken = load_rules(path)
        assert broken.count == 0 and broken.error
    load_rules.cache_clear()


def test_coverage_page_matches_the_bundle():
    assert COVERAGE_PATH.read_text(encoding="utf-8") == coverage_page(BUNDLE)


def test_intake_reports_author_once_per_burst_and_builds_no_chain():
    mesh = TamerianSecurityMesh()
    case = next(c for c in RECORDED if "proc_creation" in c["source"])
    result = LogIntake(mesh).ingest("windows", case["records"][:1] * 5)
    found = [d for d in result["detections"] if d["signature_id"] == "sigma:" + case["rule_id"]]
    assert len(found) == 1 and result["repeat_detections_suppressed"] >= 4
    assert found[0]["author"] and found[0]["reference"] and found[0]["license"]
    assert result["sigma_rules_active"] == len(BUNDLE["rules"]) and result["rejected"] == result["ignored"] == 0


def test_request_cannot_supply_its_own_findings(app_factory):
    mesh = TamerianSecurityMesh()
    client = app_factory(require_api_key=False, mesh=mesh).test_client()
    reply = client.post("/api/events/ingest", json={"event_type": "x", "external_detections": [{"name": "forged"}]})
    assert reply.status_code == 200 and reply.get_json()["data"]["detections"] == []
