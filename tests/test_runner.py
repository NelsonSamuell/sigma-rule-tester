import importlib.util
import json
from pathlib import Path

import pytest

from sigma_harness.events import Event, FieldTracker, flatten, iter_events
from sigma_harness.matcher import MISSING
from sigma_harness.mapping import load_mapping
from sigma_harness.models import Case, Expectation, InputError, RuleError, Status
from sigma_harness.coverage import compute_coverage, corpus_techniques
from sigma_harness.report import format_run, to_json
from sigma_harness.runner import allowed_false_positives, load_cases, run_case

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
RULES = FIXTURES / "rules"
EVENTS = FIXTURES / "events"
SYSMON = load_mapping("sysmon_evtx")


def make_case(rule: str, **kwargs) -> Case:
    return Case(
        name=kwargs.pop("name", "case"),
        path="test.yaml",
        rule=str(RULES / rule),
        mapping=kwargs.pop("mapping", "sysmon_evtx"),
        positives=kwargs.pop("positives", [str(EVENTS / "positive.jsonl")]),
        negatives=kwargs.pop("negatives", [str(EVENTS / "baseline.jsonl")]),
        **kwargs,
    )


def test_flatten_uses_dotted_paths_and_keeps_lists():
    flat = flatten({"Event": {"System": {"EventID": 1}}, "tags": ["a", "b"]})
    assert flat == {"Event.System.EventID": 1, "tags": ["a", "b"]}


def test_mapping_candidates_are_tried_in_order():
    event = Event({"winlog": {"event_data": {"Image": "cmd.exe"}}}, SYSMON)
    assert event.field("Image") == "cmd.exe"


def test_field_falls_back_to_the_sigma_name():
    event = Event({"Image": "cmd.exe"}, SYSMON)
    assert event.field("Image") == "cmd.exe"


def test_event_id_can_come_from_a_text_node():
    event = Event({"Event": {"System": {"EventID": {"#text": "1"}}}}, SYSMON)
    assert event.field("EventID") == "1"


def test_unmapped_field_is_recorded():
    tracker = FieldTracker()
    event = Event({"Event": {"EventData": {"Image": "cmd.exe"}}}, SYSMON, tracker)
    event.field("Image")
    event.field("RuleName")
    assert tracker.unmapped() == ["RuleName"]


def test_a_mapped_but_absent_field_is_not_unmapped():
    tracker = FieldTracker()
    event = Event({"Event": {"EventData": {"Image": "cmd.exe"}}}, SYSMON, tracker)
    assert event.field("CommandLine") is MISSING
    assert tracker.unmapped() == []


def test_keywords_join_the_string_values():
    event = Event({"a": "run whoami", "b": 4688, "c": ["net", "user"]})
    assert event.keywords() == "run whoami net user"


def test_jsonl_events_are_streamed():
    assert sum(1 for _ in iter_events(EVENTS / "positive.jsonl")) == 8


def test_json_array_and_records_object(tmp_path):
    array = tmp_path / "array.json"
    array.write_text(json.dumps([{"Image": "a.exe"}, {"Image": "b.exe"}]))
    wrapped = tmp_path / "wrapped.json"
    wrapped.write_text(json.dumps({"records": [{"Image": "a.exe"}]}))
    assert len(list(iter_events(array))) == 2
    assert len(list(iter_events(wrapped))) == 1


def test_json_object_without_an_event_array_is_an_input_error(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"hits": [{"Image": "a.exe"}]}))
    with pytest.raises(InputError):
        list(iter_events(path))


def test_invalid_json_line_names_the_line(tmp_path):
    path = tmp_path / "broken.jsonl"
    path.write_text('{"Image": "a.exe"}\nnot json\n')
    with pytest.raises(InputError) as excinfo:
        list(iter_events(path))
    assert ":2:" in str(excinfo.value)


def test_unknown_extension_and_missing_file_are_input_errors(tmp_path):
    path = tmp_path / "events.csv"
    path.write_text("Image\n")
    with pytest.raises(InputError):
        list(iter_events(path))
    with pytest.raises(InputError):
        list(iter_events(tmp_path / "absent.jsonl"))


@pytest.mark.skipif(
    importlib.util.find_spec("evtx") is not None, reason="the evtx extra is installed"
)
def test_evtx_without_the_extra_names_the_conversion_tool(tmp_path):
    path = tmp_path / "Security.evtx"
    path.write_bytes(b"ElfFile")
    with pytest.raises(InputError) as excinfo:
        list(iter_events(path))
    assert "evtx_dump" in str(excinfo.value)


def test_unknown_mapping_is_an_input_error():
    with pytest.raises(InputError):
        load_mapping("does_not_exist")


def test_case_passes_on_positives_and_stays_quiet_on_baseline():
    result = run_case(make_case("simple_match.yml"))
    assert result.status is Status.PASS
    assert result.positive_matches == 3
    assert result.baseline_matches == 0
    assert result.baseline_events == 14


def test_case_fails_when_the_rule_does_not_fire():
    result = run_case(make_case("simple_match.yml", positives=[str(EVENTS / "baseline.jsonl")]))
    assert result.status is Status.FAIL_NO_MATCH
    assert "expected at least 1" in result.reason


def test_case_fails_on_baseline_matches():
    result = run_case(make_case("wildcard_and_not.yml"))
    assert result.status is Status.FAIL_FALSE_POSITIVE
    assert result.baseline_matches == 2


def test_a_rate_allowance_can_absorb_baseline_matches():
    result = run_case(
        make_case("wildcard_and_not.yml", expect=Expectation(1, "5/10"))
    )
    assert result.status is Status.PASS


def test_unsupported_rule_is_reported_with_the_reason():
    result = run_case(make_case("unsupported_modifier.yml"))
    assert result.status is Status.UNSUPPORTED
    assert "base64offset" in result.reason


def test_expected_unsupported_rule_passes():
    case = make_case("unsupported_modifier.yml", expect=Expectation(status=Status.UNSUPPORTED))
    assert run_case(case).status is Status.PASS


def test_expected_unsupported_rule_that_compiles_is_an_error():
    case = make_case("simple_match.yml", expect=Expectation(status=Status.UNSUPPORTED))
    result = run_case(case)
    assert result.status is Status.ERROR


def test_missing_rule_file_is_an_error():
    case = make_case("does_not_exist.yml")
    result = run_case(case)
    assert result.status is Status.ERROR
    assert "not found" in result.reason


def test_unmapped_fields_are_reported_on_the_result(tmp_path):
    rule = tmp_path / "unmapped.yml"
    rule.write_text(
        "title: unmapped field\ndetection:\n  selection:\n    RuleName: whoami\n  condition: selection\n"
    )
    case = Case(
        name="unmapped",
        path="test.yaml",
        rule=str(rule),
        mapping="sysmon_evtx",
        positives=[],
        negatives=[str(EVENTS / "baseline.jsonl")],
    )
    result = run_case(case)
    assert result.unmapped_fields == ["RuleName"]


def test_load_cases_reads_every_document_and_applies_defaults():
    cases = load_cases(ROOT / "cases")
    assert [case.name for case in cases] == [
        "whoami discovery",
        "local account enumeration",
        "encoded powershell",
    ]
    assert cases[2].expect.min_matches == 1
    assert cases[2].expect.max_false_positives == 0


def test_case_file_without_a_rule_is_an_input_error(tmp_path):
    path = tmp_path / "case.yaml"
    path.write_text("mapping: sysmon_evtx\n")
    with pytest.raises(InputError):
        load_cases(path)


def test_rate_allowances():
    assert allowed_false_positives(5, 1_000_000) == 5
    assert allowed_false_positives("5/1M", 2_000_000) == 10
    assert allowed_false_positives("1/1000", 500) == 0.5
    with pytest.raises(RuleError):
        allowed_false_positives("many", 10)


def test_corpus_techniques_only_counts_technique_directories(tmp_path):
    (tmp_path / "atomic" / "T1033").mkdir(parents=True)
    (tmp_path / "atomic" / "T1087.001").mkdir()
    (tmp_path / "baseline").mkdir()
    assert corpus_techniques(tmp_path) == ["T1033", "T1087.001"]


def test_coverage_separates_gaps_from_untested_rules(tmp_path):
    for technique in ("T1033", "T1566.001"):
        (tmp_path / technique).mkdir()
    fired = run_case(make_case("simple_match.yml"))
    untested = run_case(make_case("quantifier.yml", positives=[], expect=Expectation(0, 10)))
    report = compute_coverage([fired, untested], tmp_path)
    assert report.detection_gaps == ["T1566.001"]
    assert [item.rule for item in report.untested_rules] == ["quantifier"]
    assert report.untested_rules[0].techniques == ["T1059.001"]


def test_report_lines_up_and_names_the_reason():
    results = [run_case(make_case("wildcard_and_not.yml")), run_case(make_case("unsupported_modifier.yml"))]
    text = format_run(results)
    lines = text.splitlines()
    assert lines[0].startswith("RESULT")
    assert lines[1].startswith("FAIL_FALSE_POSITIVE")
    assert "reason: 2 matches on baseline, allowed 0" in text
    assert "base64offset" in text
    assert "2 cases: 0 passed, 1 failed, 1 unsupported" in text


def test_json_report_carries_every_section():
    results = [run_case(make_case("simple_match.yml"))]
    document = to_json(results, compute_coverage(results, None))
    assert set(document) == {"cases", "summary", "unmapped_fields", "coverage"}
    assert document["summary"]["passed"] == 1
    assert document["cases"][0]["baseline_events"] == 14
