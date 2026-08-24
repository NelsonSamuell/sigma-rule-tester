from pathlib import Path

import pytest

from sigma_harness.matcher import MISSING
from sigma_harness.models import ConditionError, InputError, RuleError, UnsupportedFeature
from sigma_harness.rule import compile_rule, load_rule, technique_ids

FIXTURES = Path(__file__).parent / "fixtures" / "rules"


class FakeEvent:
    def __init__(self, data: dict) -> None:
        self._data = data

    def field(self, name: str):
        return self._data.get(name, MISSING)

    def keywords(self) -> str:
        return " ".join(str(value) for value in self._data.values() if value is not None)


def compile_detection(detection: dict):
    return compile_rule({"title": "test", "detection": detection}, Path("test.yml"))


def test_load_simple_rule():
    rule = load_rule(FIXTURES / "simple_match.yml")
    assert rule.name == "simple_match"
    assert rule.title == "Whoami execution"
    assert rule.fields() == ["EventID", "Image"]
    assert rule.technique_tags() == ["T1033"]


def test_simple_rule_matches_and_misses():
    rule = load_rule(FIXTURES / "simple_match.yml")
    hit = FakeEvent({"EventID": 1, "Image": "C:\\Windows\\System32\\whoami.exe"})
    miss = FakeEvent({"EventID": 1, "Image": "C:\\Windows\\System32\\cmd.exe"})
    assert rule.evaluate(hit).matched
    result = rule.evaluate(miss)
    assert not result.matched
    assert result.failures["selection"] == "Image|endswith"


def test_failure_names_the_first_field_that_did_not_match():
    rule = load_rule(FIXTURES / "simple_match.yml")
    result = rule.evaluate(FakeEvent({"Image": "C:\\Windows\\System32\\whoami.exe"}))
    assert not result.matched
    assert result.failures["selection"] == "EventID"


def test_and_not_condition():
    rule = load_rule(FIXTURES / "wildcard_and_not.yml")
    base = {"Image": "C:\\Windows\\System32\\net.exe", "CommandLine": "net user admin"}
    assert rule.evaluate(FakeEvent(base)).matched
    assert not rule.evaluate(FakeEvent({**base, "User": "CORP\\svc_backup"})).matched


def test_quantifier_rule():
    rule = load_rule(FIXTURES / "quantifier.yml")
    powershell = FakeEvent({"Image": "C:\\Windows\\pwsh.exe", "CommandLine": "pwsh"})
    flags = FakeEvent({"Image": "C:\\tools\\ps.exe", "CommandLine": "ps.exe -nop -w hidden"})
    service = FakeEvent(
        {
            "Image": "C:\\Windows\\pwsh.exe",
            "CommandLine": "pwsh",
            "ParentImage": "C:\\Windows\\System32\\services.exe",
        }
    )
    assert rule.evaluate(powershell).matched
    assert rule.evaluate(flags).matched
    assert not rule.evaluate(service).matched


def test_list_of_maps_is_an_or():
    rule = compile_detection(
        {
            "selection": [{"Image": "cmd.exe"}, {"Image": "wscript.exe"}],
            "condition": "selection",
        }
    )
    assert rule.evaluate(FakeEvent({"Image": "wscript.exe"})).matched
    assert not rule.evaluate(FakeEvent({"Image": "explorer.exe"})).matched


def test_fields_in_one_map_are_anded():
    rule = compile_detection({"selection": {"A": "1", "B": "2"}, "condition": "selection"})
    assert not rule.evaluate(FakeEvent({"A": "1"})).matched
    assert rule.evaluate(FakeEvent({"A": "1", "B": "2"})).matched


def test_keyword_list_matches_any_string_value():
    rule = compile_detection({"keywords": ["mimikatz"], "condition": "keywords"})
    assert rule.evaluate(FakeEvent({"CommandLine": "run mimikatz.exe now"})).matched
    assert not rule.evaluate(FakeEvent({"CommandLine": "run notepad.exe"})).matched


def test_null_value_matches_absent_field():
    rule = compile_detection({"selection": {"ParentImage": None}, "condition": "selection"})
    assert rule.evaluate(FakeEvent({"Image": "cmd.exe"})).matched
    assert rule.evaluate(FakeEvent({"ParentImage": None})).matched
    assert not rule.evaluate(FakeEvent({"ParentImage": "explorer.exe"})).matched


def test_unsupported_modifier_names_the_modifier():
    with pytest.raises(UnsupportedFeature) as excinfo:
        load_rule(FIXTURES / "unsupported_modifier.yml")
    assert "base64offset" in str(excinfo.value)


def test_aggregation_condition_is_unsupported():
    with pytest.raises(UnsupportedFeature):
        compile_detection({"selection": {"A": 1}, "condition": "selection | count() by A > 5"})


def test_timeframe_is_unsupported():
    with pytest.raises(UnsupportedFeature):
        compile_detection({"selection": {"A": 1}, "condition": "selection", "timeframe": "5m"})


def test_correlation_rule_is_unsupported():
    with pytest.raises(UnsupportedFeature):
        compile_rule({"correlation": {"type": "event_count"}}, Path("test.yml"))


def test_rule_collection_is_unsupported(tmp_path):
    path = tmp_path / "collection.yml"
    path.write_text(
        "action: global\ntitle: base\n---\ndetection:\n  selection:\n    A: 1\n  condition: selection\n"
    )
    with pytest.raises(UnsupportedFeature):
        load_rule(path)


def test_missing_detection_is_a_rule_error():
    with pytest.raises(RuleError):
        compile_rule({"title": "no detection"}, Path("test.yml"))


def test_missing_condition_is_a_rule_error():
    with pytest.raises(RuleError):
        compile_detection({"selection": {"A": 1}})


def test_scalar_search_identifier_is_a_rule_error():
    with pytest.raises(RuleError):
        compile_detection({"selection": "whoami", "condition": "selection"})


def test_unknown_identifier_in_condition_is_a_condition_error():
    with pytest.raises(ConditionError):
        compile_detection({"selection": {"A": 1}, "condition": "selection and filter"})


def test_invalid_yaml_is_a_rule_error(tmp_path):
    path = tmp_path / "broken.yml"
    path.write_text("title: [unclosed\n")
    with pytest.raises(RuleError):
        load_rule(path)


def test_missing_file_is_an_input_error():
    with pytest.raises(InputError):
        load_rule(FIXTURES / "does_not_exist.yml")


def test_technique_ids_ignores_other_tags():
    assert technique_ids(["attack.t1059.001", "attack.execution", "cve.2021.44228"]) == [
        "T1059.001"
    ]
