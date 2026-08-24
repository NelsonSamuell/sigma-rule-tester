"""Test case loading and execution."""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from pathlib import Path
from typing import Any, Iterable, Iterator

import yaml

from .events import FieldTracker, iter_events
from .mapping import FieldMapping, load_mapping
from .models import (
    CaseResult,
    Expectation,
    HarnessError,
    InputError,
    RuleError,
    Status,
    Case,
    UnsupportedFeature,
)
from .rule import CompiledRule, load_rule

SLOW_MICROSECONDS_PER_EVENT = 100.0
_SCALES = {"K": 1_000, "M": 1_000_000, "G": 1_000_000_000}


def parse_scale(text: str) -> int:
    """Parse the denominator of a rate such as `1M`."""
    cleaned = text.strip().replace(",", "")
    suffix = cleaned[-1:].upper()
    if suffix in _SCALES:
        number, scale = cleaned[:-1] or "1", _SCALES[suffix]
    else:
        number, scale = cleaned, 1
    if not number.isdigit():
        raise RuleError(f"invalid rate denominator {text!r}")
    return int(number) * scale


def allowed_false_positives(value: Any, baseline_events: int) -> float:
    """Resolve `max_false_positives`, which is a count or a rate like `5/1M`."""
    if isinstance(value, bool):
        raise RuleError("max_false_positives must be a count or a rate")
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if "/" not in text:
        if not text.replace(".", "", 1).isdigit():
            raise RuleError(f"invalid max_false_positives {value!r}")
        return float(text)
    count, _, per = text.partition("/")
    if not count.strip().replace(".", "", 1).isdigit():
        raise RuleError(f"invalid max_false_positives {value!r}")
    return float(count) * baseline_events / parse_scale(per)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _parse_expectation(document: Any) -> Expectation:
    if document is None:
        return Expectation()
    if not isinstance(document, dict):
        raise RuleError("expect must be a map")
    status = document.get("status")
    if status is not None and str(status).lower() != "unsupported":
        raise RuleError(f"unsupported expect status {status!r}")
    return Expectation(
        min_matches=int(document.get("min_matches", 1)),
        max_false_positives=document.get("max_false_positives", 0),
        status=Status.UNSUPPORTED if status is not None else None,
    )


def _parse_case(document: Any, path: Path) -> Case:
    if not isinstance(document, dict):
        raise InputError(f"{path}: case is not a YAML map")
    rule = document.get("rule")
    if not rule:
        raise InputError(f"{path}: case has no rule")
    return Case(
        name=str(document.get("name", Path(str(rule)).stem)),
        path=str(path),
        rule=str(rule),
        mapping=document.get("mapping"),
        positives=_as_list(document.get("positives")),
        negatives=_as_list(document.get("negatives")),
        expect=_parse_expectation(document.get("expect")),
    )


def load_cases(path: str | Path) -> list[Case]:
    """Load every case from a file or from a directory of case files."""
    root = Path(path)
    if root.is_dir():
        files = sorted(
            [*root.glob("*.yaml"), *root.glob("*.yml")], key=lambda item: item.name
        )
    elif root.is_file():
        files = [root]
    else:
        raise InputError(f"cases not found: {root}")
    cases: list[Case] = []
    for file in files:
        try:
            documents = [
                document
                for document in yaml.safe_load_all(file.read_text(encoding="utf-8"))
                if document is not None
            ]
        except yaml.YAMLError as exc:
            raise InputError(f"{file}: invalid YAML: {exc}") from exc
        for document in documents:
            cases.append(_parse_case(document, file))
    if not cases:
        raise InputError(f"no test cases found in {root}")
    return cases


def _resolve(path: str, directory: str | None) -> Path:
    candidate = Path(path)
    if candidate.is_file() or directory is None:
        return candidate
    return Path(directory) / candidate


def _count_matches(
    rule: CompiledRule,
    paths: Iterable[str],
    mapping: FieldMapping,
    tracker: FieldTracker,
) -> tuple[int, int, float]:
    matches = 0
    events = 0
    elapsed = 0.0
    for path in paths:
        for event in iter_events(path, mapping, tracker):
            events += 1
            started = time.perf_counter()
            matched = rule.evaluate(event).matched
            elapsed += time.perf_counter() - started
            if matched:
                matches += 1
    return matches, events, elapsed


def run_case(
    case: Case,
    rules_dir: str | None = None,
    mapping_override: str | None = None,
) -> CaseResult:
    """Run one test case and classify the outcome."""
    result = CaseResult(case=case, rule_name=Path(case.rule).stem, status=Status.ERROR)
    try:
        rule = load_rule(_resolve(case.rule, rules_dir))
    except UnsupportedFeature as exc:
        result.status = Status.PASS if case.expect.status is Status.UNSUPPORTED else Status.UNSUPPORTED
        result.reason = str(exc)
        return result
    except HarnessError as exc:
        result.reason = str(exc)
        return result

    result.rule_name = rule.name
    result.tags = rule.tags
    if case.expect.status is Status.UNSUPPORTED:
        result.reason = "rule compiled but the case expects it to be unsupported"
        return result

    tracker = FieldTracker()
    try:
        mapping = load_mapping(mapping_override or case.mapping)
        positives, positive_events, positive_time = _count_matches(
            rule, case.positives, mapping, tracker
        )
        negatives, baseline_events, baseline_time = _count_matches(
            rule, case.negatives, mapping, tracker
        )
        allowed = allowed_false_positives(case.expect.max_false_positives, baseline_events)
    except HarnessError as exc:
        result.reason = str(exc)
        result.unmapped_fields = tracker.unmapped()
        return result

    result.positive_matches = positives
    result.positive_events = positive_events
    result.baseline_matches = negatives
    result.baseline_events = baseline_events
    result.seconds = positive_time + baseline_time
    result.slow = result.microseconds_per_event > SLOW_MICROSECONDS_PER_EVENT
    result.unmapped_fields = tracker.unmapped()

    if positives < case.expect.min_matches:
        result.status = Status.FAIL_NO_MATCH
        result.reason = f"{positives} matches on positives, expected at least {case.expect.min_matches}"
    elif negatives > allowed:
        result.status = Status.FAIL_FALSE_POSITIVE
        result.reason = (
            f"{negatives} matches on baseline, allowed {_format_allowance(case.expect.max_false_positives, allowed)}"
        )
    else:
        result.status = Status.PASS
    return result


def _format_allowance(configured: Any, allowed: float) -> str:
    if isinstance(configured, str) and "/" in configured:
        return f"{allowed:.2f} ({configured})"
    return f"{allowed:g}"


def run_cases(
    cases: Iterable[Case],
    rules_dir: str | None = None,
    mapping_override: str | None = None,
) -> Iterator[CaseResult]:
    """Run every case in order."""
    for case in cases:
        yield run_case(case, rules_dir, mapping_override)


@dataclass
class ScanResult:
    """What one debugging scan of a rule over an event file found."""

    rule: CompiledRule
    events: int = 0
    matches: int = 0
    samples: list[tuple[int, dict[str, Any]]] = dataclass_field(default_factory=list)
    failed_searches: Counter = dataclass_field(default_factory=Counter)
    failed_fields: dict[str, Counter] = dataclass_field(default_factory=dict)
    unmapped_fields: list[str] = dataclass_field(default_factory=list)


def scan_events(
    rule: CompiledRule,
    paths: Iterable[str],
    mapping: FieldMapping,
    sample_limit: int = 10,
) -> ScanResult:
    """Evaluate a rule over events, recording why non-matching events did not match."""
    tracker = FieldTracker()
    scan = ScanResult(rule=rule)
    fields = rule.fields()
    for path in paths:
        for event in iter_events(path, mapping, tracker):
            scan.events += 1
            result = rule.evaluate(event, explain=True)
            if result.matched:
                scan.matches += 1
                if len(scan.samples) < sample_limit:
                    values = {name: event.field(name) for name in fields}
                    scan.samples.append((scan.events, values))
                continue
            for name, matched in result.searches.items():
                if matched:
                    continue
                scan.failed_searches[name] += 1
                failure = result.failures.get(name)
                if failure is not None:
                    scan.failed_fields.setdefault(name, Counter())[failure] += 1
    scan.unmapped_fields = tracker.unmapped()
    return scan
