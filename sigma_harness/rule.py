"""Sigma YAML parsing into a compiled, evaluable rule."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import yaml

from .condition import Node, parse_condition
from .matcher import FieldMatcher, KeywordMatcher
from .models import InputError, RuleError, UnsupportedFeature

UNSUPPORTED_DETECTION_KEYS = {"timeframe"}
UNSUPPORTED_RULE_KEYS = {"correlation", "action"}


class EventLike(Protocol):
    """What a compiled rule needs from an event."""

    def field(self, name: str) -> Any: ...

    def keywords(self) -> str: ...


@dataclass
class SearchIdentifier:
    """One named search in a rule's detection map."""

    name: str
    alternatives: list[list[FieldMatcher]] = field(default_factory=list)
    keywords: KeywordMatcher | None = None

    def evaluate(self, event: EventLike) -> tuple[bool, str | None]:
        """Return whether the search matches, and the first field that did not."""
        if self.keywords is not None:
            return self.keywords.matches(event.keywords()), None
        first_failure: str | None = None
        for matchers in self.alternatives:
            failure: str | None = None
            for matcher in matchers:
                if not matcher.matches(event.field(matcher.field)):
                    failure = matcher.describe()
                    break
            if failure is None:
                return True, None
            if first_failure is None:
                first_failure = failure
        return False, first_failure

    def fields(self) -> list[str]:
        names: list[str] = []
        for matchers in self.alternatives:
            for matcher in matchers:
                if matcher.field not in names:
                    names.append(matcher.field)
        return names

    def describe(self) -> list[str]:
        if self.keywords is not None:
            return [f"  keyword {value!r}" for value in self.keywords.values]
        lines: list[str] = []
        for index, matchers in enumerate(self.alternatives):
            if len(self.alternatives) > 1:
                lines.append(f"  alternative {index + 1}")
            for matcher in matchers:
                prefix = "    " if len(self.alternatives) > 1 else "  "
                lines.append(f"{prefix}{matcher.describe()} = {matcher.value!r}")
        return lines


@dataclass
class RuleMatch:
    """Result of evaluating one rule against one event."""

    matched: bool
    searches: dict[str, bool]
    failures: dict[str, str]


@dataclass
class CompiledRule:
    """A Sigma rule reduced to matchers and a condition tree."""

    path: Path
    name: str
    title: str
    id: str
    level: str
    status: str
    tags: list[str]
    logsource: dict[str, Any]
    searches: dict[str, SearchIdentifier]
    condition_text: str
    condition: Node

    def evaluate(self, event: EventLike, explain: bool = False) -> RuleMatch:
        """Evaluate the rule against one event."""
        results: dict[str, bool] = {}
        failures: dict[str, str] = {}

        def resolve(name: str) -> bool:
            if name not in results:
                matched, failure = self.searches[name].evaluate(event)
                results[name] = matched
                if failure is not None:
                    failures[name] = failure
            return results[name]

        if explain:
            for name in self.searches:
                resolve(name)
        matched = self.condition.evaluate(resolve)
        return RuleMatch(matched, results, failures)

    def fields(self) -> list[str]:
        """Every event field the rule references, in first-seen order."""
        names: list[str] = []
        for search in self.searches.values():
            for name in search.fields():
                if name not in names:
                    names.append(name)
        return names

    def technique_tags(self) -> list[str]:
        return technique_ids(self.tags)


def technique_ids(tags: list[str]) -> list[str]:
    """Normalise `attack.t1059.001` style tags to `T1059.001`."""
    techniques: list[str] = []
    for tag in tags:
        text = str(tag).strip().lower()
        if not text.startswith("attack.t"):
            continue
        technique = text[len("attack.") :].upper()
        if technique not in techniques:
            techniques.append(technique)
    return techniques


def _split_field(key: str) -> tuple[str, list[str]]:
    parts = str(key).split("|")
    name = parts[0].strip()
    if not name:
        raise RuleError(f"empty field name in {key!r}")
    return name, [part.strip().lower() for part in parts[1:]]


def _compile_map(mapping: dict[str, Any]) -> list[FieldMatcher]:
    matchers: list[FieldMatcher] = []
    for key, value in mapping.items():
        name, modifiers = _split_field(key)
        matchers.append(FieldMatcher(name, modifiers, value))
    return matchers


def _compile_search(name: str, value: Any) -> SearchIdentifier:
    if isinstance(value, dict):
        return SearchIdentifier(name, alternatives=[_compile_map(value)])
    if isinstance(value, list):
        if not value:
            raise RuleError(f"search identifier {name!r} is empty")
        if all(isinstance(item, dict) for item in value):
            return SearchIdentifier(name, alternatives=[_compile_map(item) for item in value])
        if any(isinstance(item, (dict, list)) for item in value):
            raise RuleError(f"search identifier {name!r} mixes maps and keywords")
        return SearchIdentifier(name, keywords=KeywordMatcher(value))
    raise RuleError(f"search identifier {name!r} must be a map or a list")


def compile_rule(document: dict[str, Any], path: Path) -> CompiledRule:
    """Compile an already parsed Sigma rule document."""
    if not isinstance(document, dict):
        raise RuleError("rule is not a YAML map")
    for key in UNSUPPORTED_RULE_KEYS:
        if key in document:
            raise UnsupportedFeature(f"{key} rule")

    detection = document.get("detection")
    if not isinstance(detection, dict):
        raise RuleError("rule has no detection map")
    for key in detection:
        if key in UNSUPPORTED_DETECTION_KEYS:
            raise UnsupportedFeature(f"detection key {key}")
    condition_text = detection.get("condition")
    if condition_text is None:
        raise RuleError("detection has no condition")
    if not isinstance(condition_text, str):
        raise RuleError("condition must be a string")

    searches = {
        name: _compile_search(name, value)
        for name, value in detection.items()
        if name != "condition"
    }
    if not searches:
        raise RuleError("detection has no search identifiers")

    condition = parse_condition(condition_text, list(searches))
    tags = [str(tag) for tag in document.get("tags") or []]
    logsource = document.get("logsource") or {}
    return CompiledRule(
        path=path,
        name=path.stem,
        title=str(document.get("title", path.stem)),
        id=str(document.get("id", "")),
        level=str(document.get("level", "")),
        status=str(document.get("status", "")),
        tags=tags,
        logsource=logsource if isinstance(logsource, dict) else {},
        searches=searches,
        condition_text=condition_text,
        condition=condition,
    )


def load_rule(path: str | Path) -> CompiledRule:
    """Read a Sigma rule file and compile it."""
    rule_path = Path(path)
    if not rule_path.is_file():
        raise InputError(f"rule not found: {rule_path}")
    try:
        documents = list(yaml.safe_load_all(rule_path.read_text(encoding="utf-8")))
    except yaml.YAMLError as exc:
        raise RuleError(f"invalid YAML: {exc}") from exc
    documents = [document for document in documents if document is not None]
    if not documents:
        raise RuleError("rule file is empty")
    if len(documents) > 1:
        raise UnsupportedFeature("rule collection")
    return compile_rule(documents[0], rule_path)
