"""Value matching for Sigma field/value pairs, including field modifiers."""

from __future__ import annotations

import ipaddress
import operator
import re
from typing import Any, Callable, Sequence

from .models import RuleError, UnsupportedFeature


class _Missing:
    """Sentinel for a field that the event does not have at all."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "MISSING"

    def __bool__(self) -> bool:
        return False


MISSING = _Missing()

STRING_MODIFIERS = frozenset({"contains", "startswith", "endswith"})
COMPARE_MODIFIERS = frozenset({"gt", "gte", "lt", "lte"})
SUPPORTED_MODIFIERS = STRING_MODIFIERS | COMPARE_MODIFIERS | {
    "all",
    "re",
    "cased",
    "cidr",
}

_COMPARISONS: dict[str, Callable[[float, float], bool]] = {
    "gt": operator.gt,
    "gte": operator.ge,
    "lt": operator.lt,
    "lte": operator.le,
}

Predicate = Callable[[Any], bool]


def wildcard_to_regex(value: str) -> str:
    """Translate a Sigma plain value into a regex source string.

    `*` and `?` are wildcards, `\\*` and `\\?` are literals, everything else is
    escaped.
    """
    out: list[str] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value) and value[index + 1] in "*?\\":
            out.append(re.escape(value[index + 1]))
            index += 2
            continue
        if char == "*":
            out.append(".*")
        elif char == "?":
            out.append(".")
        else:
            out.append(re.escape(char))
        index += 1
    return "".join(out)


def to_text(value: Any) -> str:
    """Render an event or rule value the way Sigma compares it."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _candidates(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _event_texts(value: Any) -> list[str]:
    return [to_text(item) for item in _candidates(value) if item is not None]


def _absent(value: Any) -> bool:
    return value is MISSING or value is None


def _null_predicate(value: Any) -> bool:
    return _absent(value)


def _regex_predicate(pattern: str, field: str) -> Predicate:
    try:
        regex = re.compile(pattern)
    except re.error as exc:
        raise RuleError(f"invalid regular expression for {field}: {exc}") from exc

    def predicate(value: Any) -> bool:
        if _absent(value):
            return False
        return any(regex.search(text) for text in _event_texts(value))

    return predicate


def _cidr_predicate(value: Any, field: str) -> Predicate:
    try:
        network = ipaddress.ip_network(to_text(value), strict=False)
    except ValueError as exc:
        raise RuleError(f"invalid network for {field}|cidr: {exc}") from exc

    def predicate(event_value: Any) -> bool:
        if _absent(event_value):
            return False
        for text in _event_texts(event_value):
            try:
                address = ipaddress.ip_address(text.strip())
            except ValueError:
                continue
            if address in network:
                return True
        return False

    return predicate


def to_number(value: Any) -> float | None:
    """Coerce a value to a float, or return None when it is not numeric."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _compare_predicate(modifier: str, value: Any, field: str) -> Predicate:
    threshold = to_number(value)
    if threshold is None:
        raise RuleError(f"non-numeric value for {field}|{modifier}: {value!r}")
    compare = _COMPARISONS[modifier]

    def predicate(event_value: Any) -> bool:
        if _absent(event_value):
            return False
        for candidate in _candidates(event_value):
            number = to_number(candidate)
            if number is not None and compare(number, threshold):
                return True
        return False

    return predicate


def _text_predicate(modifiers: Sequence[str], value: Any) -> Predicate:
    pattern = wildcard_to_regex(to_text(value))
    if "contains" in modifiers:
        pattern = f".*{pattern}.*"
    elif "startswith" in modifiers:
        pattern = f"{pattern}.*"
    elif "endswith" in modifiers:
        pattern = f".*{pattern}"
    flags = re.DOTALL if "cased" in modifiers else re.DOTALL | re.IGNORECASE
    regex = re.compile(pattern, flags)

    def predicate(event_value: Any) -> bool:
        if _absent(event_value):
            return False
        return any(regex.fullmatch(text) for text in _event_texts(event_value))

    return predicate


def build_predicate(modifiers: Sequence[str], value: Any, field: str) -> Predicate:
    """Compile one rule value into a predicate over the event value."""
    if value is None:
        return _null_predicate
    if "re" in modifiers:
        return _regex_predicate(to_text(value), field)
    if "cidr" in modifiers:
        return _cidr_predicate(value, field)
    comparisons = [modifier for modifier in modifiers if modifier in COMPARE_MODIFIERS]
    if len(comparisons) > 1:
        raise RuleError(f"conflicting comparison modifiers on {field}")
    if comparisons:
        return _compare_predicate(comparisons[0], value, field)
    return _text_predicate(modifiers, value)


class FieldMatcher:
    """One `field|modifiers: value` pair from a search identifier."""

    __slots__ = ("field", "modifiers", "value", "conjunction", "_predicates")

    def __init__(self, field: str, modifiers: Sequence[str], value: Any) -> None:
        for modifier in modifiers:
            if modifier not in SUPPORTED_MODIFIERS:
                raise UnsupportedFeature(f"unsupported modifier {modifier}")
        self.field = field
        self.modifiers = list(modifiers)
        self.value = value
        self.conjunction = "all" in self.modifiers
        self._predicates = [
            build_predicate(self.modifiers, item, field) for item in _candidates(value)
        ]

    def matches(self, event_value: Any) -> bool:
        """Test the resolved event value, which may be MISSING."""
        if not self._predicates:
            return False
        if self.conjunction:
            return all(predicate(event_value) for predicate in self._predicates)
        return any(predicate(event_value) for predicate in self._predicates)

    def describe(self) -> str:
        return "|".join([self.field, *self.modifiers])

    def __repr__(self) -> str:
        return f"FieldMatcher({self.describe()!r})"


class KeywordMatcher:
    """A bare list of keywords matched against all string values in an event."""

    __slots__ = ("values", "_regexes")

    def __init__(self, values: Sequence[Any]) -> None:
        self.values = list(values)
        self._regexes = [
            re.compile(f".*{wildcard_to_regex(to_text(value))}.*", re.DOTALL | re.IGNORECASE)
            for value in self.values
        ]

    def matches(self, haystack: str) -> bool:
        """Test the concatenation of the event's string values."""
        return any(regex.fullmatch(haystack) for regex in self._regexes)

    def describe(self) -> str:
        return f"keywords({len(self.values)})"

    def __repr__(self) -> str:
        return f"KeywordMatcher({self.values!r})"
