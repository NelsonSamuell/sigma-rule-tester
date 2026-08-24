import pytest

from sigma_harness.matcher import MISSING, FieldMatcher, KeywordMatcher
from sigma_harness.models import RuleError, UnsupportedFeature


def test_plain_value_is_case_insensitive_by_default():
    matcher = FieldMatcher("Image", [], "C:\\Windows\\System32\\whoami.exe")
    assert matcher.matches("c:\\windows\\system32\\WHOAMI.EXE")


def test_plain_value_must_match_the_whole_field():
    matcher = FieldMatcher("Image", [], "whoami.exe")
    assert not matcher.matches("C:\\Windows\\System32\\whoami.exe")


def test_cased_modifier_makes_the_comparison_case_sensitive():
    matcher = FieldMatcher("Image", ["cased"], "whoami.exe")
    assert matcher.matches("whoami.exe")
    assert not matcher.matches("WHOAMI.EXE")


def test_wildcard_in_the_middle_of_a_value():
    matcher = FieldMatcher("CommandLine", [], "net * /domain")
    assert matcher.matches("net group /domain")
    assert not matcher.matches("net /domain")


def test_a_wildcard_after_a_path_separator_needs_a_doubled_backslash():
    wildcard = FieldMatcher("Image", [], "C:\\Users\\\\*evil.exe")
    assert wildcard.matches("C:\\Users\\jdoe\\evil.exe")
    assert not wildcard.matches("D:\\Users\\jdoe\\evil.exe")


def test_wildcard_at_both_ends():
    matcher = FieldMatcher("CommandLine", [], "*-enc*")
    assert matcher.matches("powershell.exe -enc SQBFAFgA")
    assert not matcher.matches("powershell.exe -Command Get-Process")


def test_question_mark_matches_exactly_one_character():
    matcher = FieldMatcher("Image", [], "\\rundll3?.exe")
    assert matcher.matches("\\rundll32.exe")
    assert not matcher.matches("\\rundll3210.exe")


def test_escaped_asterisk_is_a_literal():
    matcher = FieldMatcher("CommandLine", [], "select \\* from")
    assert matcher.matches("select * from")
    assert not matcher.matches("select name from")


def test_contains_all_needs_every_value_present():
    matcher = FieldMatcher("CommandLine", ["contains", "all"], ["-enc", "-noprofile"])
    assert matcher.matches("powershell.exe -noprofile -enc SQBF")
    assert not matcher.matches("powershell.exe -enc SQBF")


def test_contains_without_all_is_an_or():
    matcher = FieldMatcher("CommandLine", ["contains"], ["-enc", "-noprofile"])
    assert matcher.matches("powershell.exe -enc SQBF")


def test_startswith_and_endswith():
    starts = FieldMatcher("CommandLine", ["startswith"], "net ")
    ends = FieldMatcher("Image", ["endswith"], "\\net.exe")
    assert starts.matches("net user admin /add")
    assert not starts.matches("runas net user")
    assert ends.matches("C:\\Windows\\System32\\net.exe")
    assert not ends.matches("C:\\Windows\\System32\\netsh.exe")


def test_re_treats_an_asterisk_as_a_regex_operator_not_a_wildcard():
    literal = FieldMatcher("CommandLine", ["re"], r"/c \*")
    assert literal.matches("cmd.exe /c *")
    assert not literal.matches("cmd.exe /c dir")


def test_re_is_case_sensitive_and_unanchored():
    matcher = FieldMatcher("CommandLine", ["re"], r"Invoke-[A-Z]\w+")
    assert matcher.matches("powershell.exe Invoke-Mimikatz -DumpCreds")
    assert not matcher.matches("powershell.exe invoke-mimikatz -dumpcreds")


def test_invalid_regex_is_a_rule_error():
    with pytest.raises(RuleError):
        FieldMatcher("CommandLine", ["re"], "(unclosed")


def test_cidr_inside_and_outside_the_network():
    matcher = FieldMatcher("DestinationIp", ["cidr"], "10.0.0.0/8")
    assert matcher.matches("10.42.7.9")
    assert not matcher.matches("192.168.1.5")


def test_cidr_ignores_values_that_are_not_addresses():
    matcher = FieldMatcher("DestinationIp", ["cidr"], "10.0.0.0/8")
    assert not matcher.matches("not-an-address")


def test_null_matches_an_absent_field_and_an_explicit_none():
    matcher = FieldMatcher("ParentImage", [], None)
    assert matcher.matches(MISSING)
    assert matcher.matches(None)
    assert not matcher.matches("C:\\Windows\\explorer.exe")


def test_missing_field_never_matches_a_value():
    matcher = FieldMatcher("Image", ["contains"], "whoami")
    assert not matcher.matches(MISSING)


def test_numeric_comparison_against_a_non_numeric_event_value():
    matcher = FieldMatcher("EventID", ["gt"], 4000)
    assert matcher.matches("4688")
    assert not matcher.matches("Microsoft-Windows-Sysmon")


def test_numeric_comparison_bounds():
    assert FieldMatcher("Count", ["gte"], 5).matches(5)
    assert not FieldMatcher("Count", ["gt"], 5).matches(5)
    assert FieldMatcher("Count", ["lt"], 5).matches("4.5")
    assert FieldMatcher("Count", ["lte"], 5).matches(5)


def test_non_numeric_rule_value_for_a_comparison_is_a_rule_error():
    with pytest.raises(RuleError):
        FieldMatcher("Count", ["gt"], "many")


def test_list_event_values_match_on_any_element():
    matcher = FieldMatcher("Hashes", ["contains"], "d41d8cd9")
    assert matcher.matches(["MD5=d41d8cd98f00b204", "SHA1=da39a3ee5e6b4b0d"])


def test_unsupported_modifier_is_reported_by_name():
    with pytest.raises(UnsupportedFeature) as excinfo:
        FieldMatcher("CommandLine", ["base64offset", "contains"], "whoami")
    assert "base64offset" in str(excinfo.value)


def test_keyword_matcher_is_a_substring_search_over_the_event():
    matcher = KeywordMatcher(["mimikatz", "sekurlsa::*"])
    assert matcher.matches("cmd.exe /c sekurlsa::logonpasswords exit")
    assert not matcher.matches("cmd.exe /c dir c:\\users")
