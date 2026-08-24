"""Plain text and JSON output."""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from .coverage import CoverageReport
from .matcher import MISSING
from .models import FAILURE_STATUSES, CaseResult, Status
from .rule import CompiledRule
from .runner import ScanResult

RESULT_WIDTH = 21
MIN_RULE_WIDTH = 37
VALUE_WIDTH = 60


def summarise(results: Sequence[CaseResult]) -> dict[str, int]:
    """Count outcomes across a run."""
    return {
        "total": len(results),
        "passed": sum(1 for result in results if result.status is Status.PASS),
        "failed": sum(1 for result in results if result.status in FAILURE_STATUSES),
        "unsupported": sum(1 for result in results if result.status is Status.UNSUPPORTED),
        "errors": sum(1 for result in results if result.status is Status.ERROR),
        "slow": sum(1 for result in results if result.slow),
    }


def unmapped_fields(results: Sequence[CaseResult]) -> list[tuple[str, list[str]]]:
    """Fields no event resolved, with the rules affected, most common first."""
    affected: dict[str, list[str]] = {}
    for result in results:
        for name in result.unmapped_fields:
            rules = affected.setdefault(name, [])
            if result.rule_name not in rules:
                rules.append(result.rule_name)
    return sorted(affected.items(), key=lambda item: (-len(item[1]), item[0]))


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _summary_line(summary: dict[str, int]) -> str:
    parts = [f"{summary['passed']} passed", f"{summary['failed']} failed"]
    for key in ("unsupported", "errors", "slow"):
        if summary[key]:
            parts.append(f"{summary[key]} {key}")
    return f"{_plural(summary['total'], 'case')}: " + ", ".join(parts)


def format_run(results: Sequence[CaseResult], quiet: bool = False) -> str:
    """Render the per case table, the summary, and the unmapped field list."""
    lines: list[str] = []
    rule_width = max([MIN_RULE_WIDTH, *(len(result.rule_name) for result in results)])
    if not quiet:
        template = f"{{:<{RESULT_WIDTH}}} {{:<{rule_width}}} {{:>4}} {{:>4}} {{:>11}}"
        lines.append(template.format("RESULT", "RULE", "POS", "FP", "BASELINE"))
        for result in results:
            if result.status in {Status.UNSUPPORTED, Status.ERROR}:
                positives = false_positives = baseline = "-"
            else:
                positives = f"{result.positive_matches:,}"
                false_positives = f"{result.baseline_matches:,}"
                baseline = f"{result.baseline_events:,}"
            lines.append(
                template.format(
                    result.status.value, result.rule_name, positives, false_positives, baseline
                ).rstrip()
            )
            detail = " " * (RESULT_WIDTH + 1)
            if result.reason:
                lines.append(f"{detail}reason: {result.reason}")
            if result.slow:
                lines.append(
                    f"{detail}SLOW: {result.microseconds_per_event:.0f} microseconds per event"
                )
        lines.append("")
    lines.append(_summary_line(summarise(results)))
    unmapped = unmapped_fields(results)
    if unmapped:
        entries = ", ".join(
            f"{name} ({_plural(len(rules), 'rule')})" for name, rules in unmapped
        )
        lines.append(f"Unmapped fields: {entries}")
    return "\n".join(lines)


def format_coverage(coverage: CoverageReport) -> str:
    """Render detection gaps and untested rules as two separate lists."""
    lines: list[str] = []
    lines.append(f"Corpus techniques: {len(coverage.corpus_techniques)}")
    lines.append("")
    lines.append("Detection gaps (technique in the corpus, no rule fired on it):")
    if coverage.detection_gaps:
        lines.extend(f"  {technique}" for technique in coverage.detection_gaps)
    else:
        lines.append("  none")
    lines.append("")
    lines.append("Untested rules (technique tag with no positive evidence in any case):")
    if coverage.untested_rules:
        lines.extend(
            f"  {item.rule}  {', '.join(item.techniques)}" for item in coverage.untested_rules
        )
    else:
        lines.append("  none")
    return "\n".join(lines)


def format_rule(rule: CompiledRule) -> str:
    """Render the compiled form of one rule."""
    lines = [
        f"rule: {rule.name}",
        f"title: {rule.title}",
    ]
    if rule.id:
        lines.append(f"id: {rule.id}")
    if rule.level:
        lines.append(f"level: {rule.level}")
    if rule.logsource:
        source = ", ".join(f"{key}={value}" for key, value in rule.logsource.items())
        lines.append(f"logsource: {source}")
    if rule.tags:
        lines.append(f"tags: {', '.join(rule.tags)}")
    lines.append(f"fields: {', '.join(rule.fields())}")
    lines.append("")
    lines.append("searches:")
    for name, search in rule.searches.items():
        lines.append(f"  {name}")
        lines.extend(f"  {line}" for line in search.describe())
    lines.append("")
    lines.append(f"condition: {rule.condition_text}")
    lines.append("tree:")
    lines.append(rule.condition.render(2))
    return "\n".join(lines)


def _shorten(value: Any) -> str:
    if value is MISSING:
        return "<absent>"
    text = str(value)
    if len(text) > VALUE_WIDTH:
        return text[: VALUE_WIDTH - 3] + "..."
    return text


def format_scan(scan: ScanResult, mapping_name: str) -> str:
    """Render a match run, including why non-matching events did not match."""
    lines = [
        f"rule: {scan.rule.name} ({scan.rule.title})",
        f"mapping: {mapping_name}",
        f"events: {scan.events:,}",
        f"matches: {scan.matches:,}",
    ]
    if scan.samples:
        lines.append("")
        for index, values in scan.samples:
            rendered = "  ".join(f"{name}={_shorten(value)}" for name, value in values.items())
            lines.append(f"  event {index}  {rendered}")
        if scan.matches > len(scan.samples):
            lines.append(f"  ... {scan.matches - len(scan.samples):,} more")
    if not scan.matches and scan.events:
        lines.append("")
        lines.append("search identifiers that did not match:")
        for name, count in scan.failed_searches.most_common():
            lines.append(f"  {name}  failed on {count:,} of {scan.events:,} events")
            for field_name, field_count in scan.failed_fields.get(name, {}).most_common():
                lines.append(f"    {field_name}  {field_count:,}")
    if scan.unmapped_fields:
        lines.append("")
        lines.append(f"unmapped fields: {', '.join(scan.unmapped_fields)}")
    return "\n".join(lines)


def to_json(results: Sequence[CaseResult], coverage: CoverageReport) -> dict[str, Any]:
    """The same data as the text report, as a JSON serialisable object."""
    return {
        "cases": [result.to_dict() for result in results],
        "summary": summarise(results),
        "unmapped_fields": [
            {"field": name, "rules": rules} for name, rules in unmapped_fields(results)
        ],
        "coverage": coverage.to_dict(),
    }
