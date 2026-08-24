"""Technique coverage: corpus with no rule that fires, rules with no evidence."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .models import CaseResult
from .rule import technique_ids

TECHNIQUE_DIRECTORY = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)


@dataclass
class UntestedRule:
    rule: str
    techniques: list[str]


@dataclass
class CoverageReport:
    """Two different problems, kept apart on purpose."""

    corpus_techniques: list[str] = field(default_factory=list)
    detection_gaps: list[str] = field(default_factory=list)
    untested_rules: list[UntestedRule] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "corpus_techniques": self.corpus_techniques,
            "detection_gaps": self.detection_gaps,
            "untested_rules": [
                {"rule": item.rule, "techniques": item.techniques}
                for item in self.untested_rules
            ],
        }


def corpus_techniques(corpus_dir: str | Path) -> list[str]:
    """Technique IDs taken from directory names under the corpus."""
    root = Path(corpus_dir)
    if not root.is_dir():
        return []
    found = {
        directory.name.upper()
        for directory in root.rglob("*")
        if directory.is_dir() and TECHNIQUE_DIRECTORY.match(directory.name)
    }
    return sorted(found)


def compute_coverage(
    results: Iterable[CaseResult], corpus_dir: str | Path | None = None
) -> CoverageReport:
    """Compare techniques in the corpus with techniques rules actually fired on."""
    results = list(results)
    fired: set[str] = set()
    evidenced: set[str] = set()
    rule_techniques: dict[str, list[str]] = {}
    for result in results:
        techniques = technique_ids(result.tags)
        if not techniques:
            continue
        rule_techniques.setdefault(result.rule_name, techniques)
        if result.case.positives:
            evidenced.add(result.rule_name)
        if result.positive_matches > 0:
            fired.update(techniques)

    present = corpus_techniques(corpus_dir) if corpus_dir is not None else []
    gaps = [technique for technique in present if technique not in fired]
    untested = [
        UntestedRule(rule=name, techniques=techniques)
        for name, techniques in sorted(rule_techniques.items())
        if name not in evidenced
    ]
    return CoverageReport(corpus_techniques=present, detection_gaps=gaps, untested_rules=untested)
