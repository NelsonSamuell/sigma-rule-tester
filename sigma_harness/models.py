"""Errors, statuses, and result records shared across the harness."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class HarnessError(Exception):
    """Base class for every error the harness raises deliberately."""


class InputError(HarnessError):
    """Bad input from the user: missing file, unknown mapping, bad argument."""


class RuleError(HarnessError):
    """A rule the harness understands the shape of but cannot compile."""


class ConditionError(RuleError):
    """A condition expression that does not parse or refers to nothing."""


class UnsupportedFeature(HarnessError):
    """A rule using part of Sigma that this harness deliberately does not cover."""


class Status(str, Enum):
    PASS = "PASS"
    FAIL_NO_MATCH = "FAIL_NO_MATCH"
    FAIL_FALSE_POSITIVE = "FAIL_FALSE_POSITIVE"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"


FAILURE_STATUSES = frozenset({Status.FAIL_NO_MATCH, Status.FAIL_FALSE_POSITIVE})


@dataclass
class Expectation:
    """What a test case asserts about its rule."""

    min_matches: int = 1
    max_false_positives: str | int = 0
    status: Status | None = None


@dataclass
class TestCase:
    """One case file entry: a rule bound to positive and negative evidence."""

    name: str
    path: str
    rule: str
    mapping: str | None = None
    positives: list[str] = field(default_factory=list)
    negatives: list[str] = field(default_factory=list)
    expect: Expectation = field(default_factory=Expectation)


@dataclass
class CaseResult:
    """Outcome of running one test case."""

    case: TestCase
    rule_name: str
    status: Status
    reason: str = ""
    tags: list[str] = field(default_factory=list)
    positive_matches: int = 0
    positive_events: int = 0
    baseline_matches: int = 0
    baseline_events: int = 0
    seconds: float = 0.0
    slow: bool = False
    unmapped_fields: list[str] = field(default_factory=list)

    @property
    def evaluated_events(self) -> int:
        return self.positive_events + self.baseline_events

    @property
    def microseconds_per_event(self) -> float:
        if not self.evaluated_events:
            return 0.0
        return self.seconds * 1_000_000 / self.evaluated_events

    def to_dict(self) -> dict[str, Any]:
        return {
            "case": self.case.name,
            "case_file": self.case.path,
            "rule": self.rule_name,
            "rule_path": self.case.rule,
            "mapping": self.case.mapping,
            "status": self.status.value,
            "reason": self.reason,
            "tags": self.tags,
            "positive_matches": self.positive_matches,
            "positive_events": self.positive_events,
            "baseline_matches": self.baseline_matches,
            "baseline_events": self.baseline_events,
            "seconds": round(self.seconds, 6),
            "microseconds_per_event": round(self.microseconds_per_event, 3),
            "slow": self.slow,
            "unmapped_fields": self.unmapped_fields,
        }
