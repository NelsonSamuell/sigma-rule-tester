import pytest

from sigma_harness.condition import And, Identifier, Not, Or, Quantifier, parse_condition
from sigma_harness.models import ConditionError, UnsupportedFeature

IDENTIFIERS = ["selection", "filter", "sel_a", "sel_b", "filter_admin", "filter_svc"]


def evaluate(expression: str, matching: set[str], identifiers=None) -> bool:
    node = parse_condition(expression, identifiers or IDENTIFIERS)
    return node.evaluate(lambda name: name in matching)


def test_single_identifier():
    assert evaluate("selection", {"selection"})
    assert not evaluate("selection", set())


def test_and():
    assert evaluate("sel_a and sel_b", {"sel_a", "sel_b"})
    assert not evaluate("sel_a and sel_b", {"sel_a"})


def test_or():
    assert evaluate("sel_a or sel_b", {"sel_b"})
    assert not evaluate("sel_a or sel_b", set())


def test_not():
    assert evaluate("not filter", set())
    assert not evaluate("not filter", {"filter"})


def test_selection_and_not_filter():
    assert evaluate("selection and not filter", {"selection"})
    assert not evaluate("selection and not filter", {"selection", "filter"})
    assert not evaluate("selection and not filter", {"filter"})


def test_and_binds_tighter_than_or():
    node = parse_condition("sel_a or sel_b and filter", IDENTIFIERS)
    assert node == Or((Identifier("sel_a"), And((Identifier("sel_b"), Identifier("filter")))))
    assert evaluate("sel_a or sel_b and filter", {"sel_a"})
    assert not evaluate("sel_a or sel_b and filter", {"sel_b"})


def test_nested_parentheses():
    expression = "(sel_a or (sel_b and selection)) and not (filter or filter_admin)"
    assert evaluate(expression, {"sel_b", "selection"})
    assert not evaluate(expression, {"sel_b", "selection", "filter_admin"})
    assert not evaluate(expression, {"selection"})


def test_parentheses_change_precedence():
    assert evaluate("(sel_a or sel_b) and selection", {"sel_b", "selection"})
    assert not evaluate("(sel_a or sel_b) and selection", {"selection"})


def test_one_of_pattern():
    node = parse_condition("1 of sel*", IDENTIFIERS)
    assert node == Quantifier("any", "sel*", ("selection", "sel_a", "sel_b"))
    assert evaluate("1 of sel*", {"sel_b"})
    assert not evaluate("1 of sel*", {"filter"})


def test_all_of_pattern():
    assert evaluate("all of sel*", {"selection", "sel_a", "sel_b"})
    assert not evaluate("all of sel*", {"sel_a", "sel_b"})


def test_any_of_them():
    assert evaluate("any of them", {"filter_svc"})
    assert not evaluate("any of them", set())


def test_all_of_them():
    assert evaluate("all of them", set(IDENTIFIERS))
    assert not evaluate("all of them", {"selection"})


def test_not_one_of_filter_pattern():
    assert evaluate("selection and not 1 of filter*", {"selection"})
    assert not evaluate("selection and not 1 of filter*", {"selection", "filter_svc"})


def test_quantifier_pattern_matching_zero_identifiers_is_an_error():
    with pytest.raises(ConditionError) as excinfo:
        parse_condition("1 of missing*", IDENTIFIERS)
    assert "missing*" in str(excinfo.value)


def test_unbalanced_parenthesis_is_an_error():
    with pytest.raises(ConditionError):
        parse_condition("(selection and filter", IDENTIFIERS)
    with pytest.raises(ConditionError):
        parse_condition("selection and filter)", IDENTIFIERS)


def test_unknown_identifier_is_an_error():
    with pytest.raises(ConditionError) as excinfo:
        parse_condition("selection and typo", IDENTIFIERS)
    assert "typo" in str(excinfo.value)


def test_empty_condition_is_an_error():
    with pytest.raises(ConditionError):
        parse_condition("   ", IDENTIFIERS)


def test_dangling_operator_is_an_error():
    with pytest.raises(ConditionError):
        parse_condition("selection and", IDENTIFIERS)
    with pytest.raises(ConditionError):
        parse_condition("selection filter", IDENTIFIERS)


def test_aggregation_is_unsupported():
    with pytest.raises(UnsupportedFeature):
        parse_condition("selection | count() by Image > 5", IDENTIFIERS)
    with pytest.raises(UnsupportedFeature):
        parse_condition("selection near filter", IDENTIFIERS)


def test_an_identifier_named_like_a_keyword_still_parses():
    node = parse_condition("all and selection", ["all", "selection"])
    assert node == And((Identifier("all"), Identifier("selection")))


def test_not_is_right_associative():
    node = parse_condition("not not selection", IDENTIFIERS)
    assert node == Not(Not(Identifier("selection")))
    assert evaluate("not not selection", {"selection"})


def test_render_shows_the_tree():
    node = parse_condition("selection and not filter", IDENTIFIERS)
    assert node.render() == "and\n  identifier selection\n  not\n    identifier filter"


def test_identifiers_collects_every_referenced_name():
    node = parse_condition("1 of sel_* and not filter", IDENTIFIERS)
    assert node.identifiers() == {"sel_a", "sel_b", "filter"}
